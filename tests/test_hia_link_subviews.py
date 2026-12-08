#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify checked native subviews, retained loans and sealed cross-object calls."""
from __future__ import annotations

import argparse
import copy
import ctypes as C
import difflib
import json
import mmap
from pathlib import Path
import resource
import signal
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import bootstrap_hia_link_subviews as bootstrap
import bootstrap_hia_link_views as views_bootstrap
import bootstrap_hia_kernel as kernel_bootstrap
import build_hia_vfs_linked_io as io_build
import hia_link_subviews_support as support
from hia_link_subviews_overlay import CONTROLS
from hia_link_scalar_support import SOURCES, PROVIDER, CALLER, sha
from hia_link_views_support import weighted_lengths, call_module
from test_hia_link_scalar import compile_object
from test_hia_link_scalar_legacy import function_capacity, block_capacity, instruction_capacity
from test_hia_link_views import refusal_sources as old_refusals


def ffi(path, exported, views=1, scalars=2):
    library = C.CDLL(str(path))
    function = getattr(library, exported)
    function.argtypes = [C.c_void_p, C.c_size_t] * views + [C.c_uint64] * scalars
    function.restype = C.c_uint64
    function._keep = library
    return function


def positive(function, payloads, readonly, values, expected, after, side):
    mappings = [support.ExactGuardedView(raw, readonly=ro, side=side, salt=0x50+i)
                for i, (raw, ro) in enumerate(zip(payloads, readonly))]
    try:
        arguments = [word for view in mappings for word in (view.address, view.length)] + list(values)
        result = support.isolated_call(function, arguments)
        assert result == dict(signal=None, exit=0, value=expected), (values, result, expected)
        return dict(arguments=list(values), expected=expected, native=result,
                    mappings=[view.check(raw) for view, raw in zip(mappings, after)])
    finally:
        for view in mappings:
            view.close()


def inaccessible(function):
    memory = mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    address = C.addressof(C.c_ubyte.from_buffer(memory))
    system = C.CDLL(None, use_errno=True)
    system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    system.mprotect.restype = C.c_int
    assert system.mprotect(address, mmap.PAGESIZE, 0) == 0
    rows = []
    try:
        cases = [("empty-valid", address, 0, 0, 0, None),
                 ("empty-one-past", address, 16, 16, 0, None),
                 ("offset-past-end-empty", address, 16, 17, 0, signal.SIGILL),
                 ("offset-past-end", address, 16, 17, 1, signal.SIGILL),
                 ("size-past-end", address, 16, 0, 17, signal.SIGILL),
                 ("size-past-remainder", address, 16, 15, 2, signal.SIGILL),
                 ("nonempty-zero-extent", address, 0, 0, 1, signal.SIGILL),
                 ("offset-max", address, 16, support.MAX, 0, signal.SIGILL),
                 ("size-max", address, 16, 0, support.MAX, signal.SIGILL),
                 ("both-max", address, 16, support.MAX, support.MAX, signal.SIGILL),
                 ("max-extent-remainder", address, support.MAX, support.MAX, 1, signal.SIGILL),
                 ("derived-pointer-wrap", support.MAX-3, 16, 8, 0, signal.SIGILL),
                 ("max-derived-pointer-wrap", address, support.MAX, support.MAX, 0, signal.SIGILL)]
        for name, pointer, length, offset, size, expected_signal in cases:
            actual = support.isolated_call(function, [pointer, length, offset, size])
            assert actual["signal"] == expected_signal, (name, actual)
            if expected_signal is None:
                assert actual["exit"] == 0 and actual["value"] == 0, (name, actual)
            rows.append(dict(name=name, pointer=pointer, length=length, offset=offset, size=size,
                             expected_signal=expected_signal, native=actual,
                             backing_page_address=address, backing_page_prot_none=True,
                             input_pointer_is_backing_page=pointer==address,
                             deliberately_invalid_external_descriptor="pointer-wrap" in name,
                             no_sigsegv=True))
    finally:
        assert system.mprotect(address, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        memory.close()
    return rows


def legacy(args, output):
    output.mkdir()
    cases = [("core-" + name, raw, name in ("provider", "independent"), args.core_compiler)
             for name, raw in SOURCES.items()]
    for name in ("kernel", "vfs_open_owner", "vfs_iovec", "x86_vfs_scalar_syscalls",
                 "x86_vfs_lifecycle_syscalls", "x86_vfs_dupfd_syscalls"):
        cases.append(("core-" + name, (ROOT / "src" / (name + ".hepta")).read_bytes(), True, args.core_compiler))
    for name, bound, generator in (("functions",128,function_capacity), ("blocks",1536,block_capacity),
                                   ("instructions",8192,instruction_capacity)):
        for count in (bound, bound+1):
            cases.append((f"core-{name}-{count}", generator(count), count == bound, args.core_compiler))
    old = args.views_compiler_dir / "compiler-rebuilt-2"
    cases += [("scalar-provider", PROVIDER, True, old), ("scalar-caller", CALLER, True, old),
              ("views-provider", weighted_lengths("lengths", ["readbuf","mutbuf","mutbuf"]), True, old),
              ("views-caller", call_module("caller", "lengths", ["readbuf","mutbuf","mutbuf"]), True, old),
              ("views-reborrow", call_module("caller", "lengths", ["readbuf","mutbuf","mutbuf"], reborrow=True), True, old),
              ("views-self-rebuild", (args.views_compiler_dir / "candidate/candidate-self.hepta").read_bytes(), True, old)]
    cases += [("views-refuse-" + name, raw, False, old) for name, raw in old_refusals().items()]
    rows = []
    candidate = args.compiler_dir / "compiler-rebuilt-2"
    for name, raw, accepted, original in cases:
        observations, outputs = {}, []
        (output / (name + ".hepta")).write_bytes(raw)
        for label, compiler in (("original",original),("candidate",candidate)):
            result = subprocess.run([str(compiler)], input=raw, env={"PATH":""}, capture_output=True, timeout=120)
            (output / (name + "." + label + ".stdout")).write_bytes(result.stdout)
            (output / (name + "." + label + ".stderr")).write_bytes(result.stderr)
            observations[label] = dict(exit=result.returncode, bytes=len(result.stdout), sha256=sha(result.stdout))
            outputs.append(result.stdout)
        row = dict(name=name, source_sha256=sha(raw), accepted=accepted, observations=observations,
                   byte_identical=outputs[0] == outputs[1])
        rows.append(row)
        (output / "report.json").write_text(json.dumps(rows, indent=2, sort_keys=True) + "\n")
        assert outputs[0] == outputs[1] and all(r["exit"] == (0 if accepted else 2) for r in observations.values()), row
        assert outputs[0][:4] == b"\x7fELF" if accepted else not outputs[0], row
        if name == "views-self-rebuild":
            assert outputs[0] == old.read_bytes()
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "compiler-dir", "views-compiler-dir", "core-compiler", "kernel-compiler-dir", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--require-integration", action="store_true")
    args = parser.parse_args()
    for name in ("root", "compiler_dir", "views_compiler_dir", "core_compiler", "kernel_compiler_dir", "output"):
        setattr(args, name, getattr(args, name).resolve())
    args.output.mkdir(parents=True, exist_ok=False)
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    compiler = args.compiler_dir / "compiler-rebuilt-2"
    old = args.views_compiler_dir / "compiler-rebuilt-2"
    producer = args.kernel_compiler_dir / "compiler-rebuilt-2"
    qualification = bootstrap.validate_compiler(args.compiler_dir)
    old_qualification = views_bootstrap.validate_compiler(args.views_compiler_dir)
    producer_qualification = kernel_bootstrap.validate_compiler(args.kernel_compiler_dir)
    upstream = bootstrap.validate_upstream(args.root)
    paths = set(bootstrap.input_paths()) | {Path(__file__), ROOT / "tests/hia_link_subviews_support.py",
        ROOT / "tests/test_hia_link_scalar.py", ROOT / "tests/test_hia_link_scalar_legacy.py",
        ROOT / "tests/test_hia_link_views.py", ROOT / "tests/hia_link_views_support.py",
        ROOT / "tests/hia_link_scalar_support.py", ROOT / "tools/hia_object_snapshot.py",
        ROOT / "tools/build_hia_vfs_linked_io.py", ROOT / "tests/test_x86_vfs_scalar_syscalls.py",
        ROOT / "src/x86_vfs_scalar_syscalls.hepta", ROOT / "src/x86_vfs_linked_io_dispatch.hepta",
        ROOT / "src/x86_vfs_exec_io_syscalls.hepta", ROOT / "src/x86_vfs_exec_pio_syscalls.hepta"}
    if args.require_integration:
        paths.update(ROOT / name for name in ("Makefile", "tools/hia_link_subviews.mk",
                     ".github/workflows/native-hia-checked-subviews.yml", "docs/native-hia-checked-subviews.md"))
        assert "include tools/hia_link_subviews.mk" in (ROOT / "Makefile").read_text()
    # Include dependencies imported by the unchanged owner/model transports.
    import test_x86_vfs_scalar_syscalls as scalar_model
    import test_hia_vfs_linked_io as io_model
    for value in tuple(sys.modules.values()):
        filename = getattr(value, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    paths = sorted(paths)
    frozen = {str(path.relative_to(ROOT)):sha(path.read_bytes()) for path in paths}
    for path in paths:
        destination = args.output / "inputs" / path.relative_to(ROOT)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(path.read_bytes())
    report = dict(schema="heptakernel.native-hia-link-subviews.v1", status="FAIL", full_linux_acceptance="HOLD",
                  compiler_qualification=qualification, previous_view_qualification=old_qualification,
                  producer_qualification=producer_qualification, upstream=upstream, source_inputs=frozen,
                  guest_executions=0, unified_runtime_closed=False, general_ownership_proof=False,
                  public_runtime_alias_check=False, valid_disjoint_external_buffer_transport_required=True,
                  same_root_and_parent_rules_retained=True, compiler_refusals=[], objects=[], bundles=[],
                  dynamic_calls=[], invalid_ranges=[], native_compiler_controls=[], owner_compatibility=[])
    compiled_hashes = {}
    def save():
        (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    def compile(name, raw, accepted=True, selected=compiler, directory=None):
        directory = args.output if directory is None else directory
        obj, receipt = compile_object(directory, name, raw, compiler=selected, accepted=accepted)
        receipt["path"] = str(obj) if accepted else None
        if accepted:
            compiled_hashes[obj.resolve()] = receipt["output_sha256"]
        report["objects" if accepted else "compiler_refusals"].append(receipt)
        save()
        return obj
    def linked(name, objects, exported, view_count=1, scalar_count=2):
        directory = args.output / (name + "-linked")
        directory.mkdir()
        expected = [compiled_hashes[path.resolve()] for path in objects]
        result = io_build.admit_and_link(args.core_compiler, directory, objects, exported,
                                        expected_object_sha256=expected)
        report["bundles"].append(dict(name=name, **result))
        save()
        return ffi(result["linked"]["path"], exported, view_count, scalar_count)
    try:
        save()
        for name, raw in support.refusals().items():
            compile("refuse-" + name, raw, accepted=False)
        # The previous locked compiler also rejects the new header and names.
        compile("refuse-previous-compiler-new-header", support.range_length(), accepted=False, selected=old)
        compile("refuse-previous-compiler-new-op", support.range_length().replace(support.PROFILE,b"hepta.hia.program.link-views.v1"), accepted=False, selected=old)
        providers = {"read":compile("read-provider",support.read_provider(),selected=old),
                     "mut":compile("fill-provider",support.fill_provider(),selected=old),
                     "copy":compile("copy-provider",support.copy_provider(),selected=old)}
        functions = {}
        for mode in ("read","mut"):
            for style in ("direct","nested","cfg"):
                name, parameters, raw = support.slice_caller(mode, nested=style=="nested", cfg=style=="cfg")
                caller = compile(name,raw)
                functions[(mode,style)] = linked(name,[providers[mode],caller],name,1,len(parameters)-1)
        copy_obj = compile("copy-caller",support.copy_caller())
        copy_fn = linked("copy",[providers["copy"],copy_obj],"subview_copy",2,2)
        length_obj = compile("length",support.range_length())
        length_fn = linked("length",[length_obj],"subview_length")
        for side in ("start","end"):
            for length in (0,1,16,127,4096):
                payload = bytes((i*37+13)&255 for i in range(length))
                ranges = sorted({(0,length),(length,0),(0,0),(length//2,length-length//2),
                                 (min(1,length),max(0,length-2)),(length//2,0)})
                for offset,size in ranges:
                    selected = payload[offset:offset+size]
                    for mode in ("read","mut"):
                        expected = support.read_expected(selected) if mode=="read" else size
                        after = payload if mode=="read" else payload[:offset]+b"\xa7"*size+payload[offset+size:]
                        row = positive(functions[(mode,"direct")],[payload],[mode=="read"],
                                       [offset,size],expected,[after],side)
                        report["dynamic_calls"].append(dict(mode=mode,style="direct",**row))
                        inner_offset,inner_size = size//2,size-size//2
                        at = offset+inner_offset
                        nested_expected = support.read_expected(payload[at:at+inner_size]) if mode=="read" else inner_size
                        nested_after = payload if mode=="read" else payload[:at]+b"\xa7"*inner_size+payload[at+inner_size:]
                        row = positive(functions[(mode,"nested")],[payload],[mode=="read"],
                                       [offset,size,inner_offset,inner_size],nested_expected,[nested_after],side)
                        report["dynamic_calls"].append(dict(mode=mode,style="nested",**row))
                    destination = bytes((i*19+71)&255 for i in range(length))
                    after = destination[:offset]+selected+destination[offset+size:]
                    row = positive(copy_fn,[payload,destination],[True,False],[offset,size],4*size,
                                   [payload,after],side)
                    report["dynamic_calls"].append(dict(mode="copy",style="two-roots",**row))
            for mode in ("read","mut"):
                payload=bytes(range(64));at,size=7,23
                after=payload if mode=="read" else payload[:at]+b"\xa7"*size+payload[at+size:]
                expected=support.read_expected(payload[at:at+size]) if mode=="read" else size
                report["dynamic_calls"].append(dict(mode=mode,style="cfg",
                    **positive(functions[(mode,"cfg")],[payload],[mode=="read"],[at,size],expected,[after],side)))
            save()
        report["invalid_ranges"] = inaccessible(functions[("read","direct")])
        # The mutable emitter follows the same guards before any provider write.
        report["invalid_mutable_ranges"] = inaccessible(functions[("mut","direct")])
        save()
        report["legacy_comparisons"] = legacy(args,args.output/"legacy")
        save()
        # Real old scalar owner: call224 -> request128, state9024 -> state8992.
        # reply96 is a third, genuinely separate external allocation root.
        scalar_source = (ROOT/"src/x86_vfs_scalar_syscalls.hepta").read_bytes()
        scalar_owner = compile("scalar-owner",io_build.provider_source(scalar_source,"vfs_scalar_syscalls"),selected=old)
        scalar_adapter = support.module("scalar_subview_probe",["readbuf","mutbuf","mutbuf"],"u32",
            support.constant("zero",0)+support.constant("request_size",128)+support.constant("state_size",8992)+
            '''  request:readbuf = borrow.read_range(a0,zero,request_size)
  state:mutbuf = borrow.mut_range(a2,zero,state_size)
  result:u32 = call(request,a1,state) {"function":"vfs_scalar_syscalls"}
  _ = loan.end(state)
  _ = loan.end(request)
  ret(result)
''',effects="read,write,trap",imports="import vfs_scalar_syscalls(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n")
        scalar_obj = compile("scalar-adapter",scalar_adapter)
        scalar_fn = linked("scalar-probe",[scalar_owner,scalar_obj],"scalar_subview_probe",3,0)
        for side in ("start","end"):
            for offset in (0,1,1<<32,(1<<63)-1,-1):
                model=scalar_model.opened(cursor=7)
                before=model.encode();wanted,_=model.operate(7,0,offset,0)
                request=scalar_model.saved(8,0,offset,0)+bytes(range(96))
                reply=bytes([0xA5])*96;tail=bytes(range(32));state=before+tail
                row=positive(scalar_fn,[request,reply,state],[True,False,False],[],0,
                             [request,scalar_model.normalized(wanted),model.encode()+tail],side)
                report["owner_compatibility"].append(dict(owner="scalar",offset=offset,
                    full_64bit_reply= wanted & support.MAX,original_body_sha256=sha(scalar_source.split(b"\n",1)[1]),**row))
        original_io=io_build.build_bundle(old,args.core_compiler,args.output/"old-io-bundle")
        for row in original_io["objects"].values():
            compiled_hashes[Path(row["path"]).resolve()] = row["object_sha256"]
        io_adapter=support.module("io_subview_probe",["readbuf","mutbuf","mutbuf"],"u32",
            support.constant("zero",0)+support.constant("request_size",128)+
            '''  request:readbuf = borrow.read_range(a0,zero,request_size)
  result:u32 = call(request,a1,a2) {"function":"native_vfs_linked_io_dispatch"}
  _ = loan.end(request)
  ret(result)
''',effects="read,write,trap",imports="import native_vfs_linked_io_dispatch(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n")
        io_obj=compile("io-adapter",io_adapter)
        io_fn=linked("io-probe",[*(Path(p) for p in original_io["object_paths"]),io_obj],"io_subview_probe",3,0)
        for side in ("start","end"):
            for nr in (0,1,17,18):
                model=io_model.layout(mode=3,inode=1,cursor=2)
                state=io_model.state_of(model,1);page=io_model.PAGE;at=17;count=3;offset=1
                request=io_model.saved(nr,0,io_model.BASE+at,count,offset)+bytes(range(96))
                operation=nr+3 if nr<2 else nr-12
                result,data=model.operate(operation,0,count,offset if nr>=17 else 0,user=page[at:at+count])
                row=positive(io_fn,[request,page,state],[True,False,False],[],result & 0xffffffff,
                             [request,page[:at]+data+page[at+count:],model.encode()+state[8992:]],side)
                report["owner_compatibility"].append(dict(owner="io",number=nr,**row))
        report["old_io_provider_build"] = original_io
        save()
        good_author=(args.compiler_dir/"candidate/authoring-source.txt").read_text()
        for control in CONTROLS:
            directory=args.output/("control-"+control);directory.mkdir()
            result=subprocess.run([sys.executable,"-I","-S","-B",str(ROOT/"tools/hia_link_subviews_overlay.py"),
                "--root",str(args.root),"--output",str(directory/"candidate"),"--control",control],
                capture_output=True,timeout=120)
            (directory/"authoring.stdout").write_bytes(result.stdout);(directory/"authoring.stderr").write_bytes(result.stderr)
            assert result.returncode==0,result.stderr
            text=(directory/"candidate/authoring-source.txt").read_text()
            difference="".join(difflib.unified_diff(good_author.splitlines(True),text.splitlines(True),
                fromfile="qualified-authoring-source",tofile=control))
            assert difference
            (directory/"source.diff").write_text(difference)
            seed=(directory/"candidate/candidate-seed.hepta").read_bytes()
            made=subprocess.run([str(producer)],input=seed,env={"PATH":""},capture_output=True,timeout=120)
            (directory/"compiler.stdout").write_bytes(made.stdout);(directory/"compiler.stderr").write_bytes(made.stderr)
            assert made.returncode==0 and made.stdout[:4]==b"\x7fELF" and made.stdout!=compiler.read_bytes()
            selected=directory/"compiler";selected.write_bytes(made.stdout);selected.chmod(0o755)
            row=dict(control=control,compiler_sha256=sha(made.stdout),source_diff_sha256=sha(difference.encode()),
                     seed_sha256=sha(seed),machine_code_emitted_by_locked_native_producer=True)
            if control=="fresh-subview-root":
                raw=support.refusals()["same-root-read-mut-eight"]
                compile("accepted-forged-root",raw,selected=selected,directory=directory)
                row.update(detected=True,observation="previously refused same-root mutable/read siblings accepted",
                           unsafe_alias_object_executed=False)
            elif control=="skip-subview-range-guard":
                obj=compile("unguarded",support.range_length(),selected=selected,directory=directory)
                function=linked(control,[obj],"subview_length")
                view=support.ExactGuardedView(b"x"*16,readonly=True,side="start")
                try:
                    actual=support.isolated_call(function,[view.address,16,17,0])
                    assert actual==dict(signal=None,exit=0,value=0),actual
                    unchanged=view.check(b"x"*16)
                finally:view.close()
                row.update(detected=True,native=actual,expected_signal=signal.SIGILL,mapping=unchanged)
            else:
                obj=compile("wrong-descriptor",support.copy_caller(),selected=selected,directory=directory)
                function=linked(control,[providers["copy"],obj],"subview_copy",2,2)
                source=bytes((i*37+13)&255 for i in range(64));destination=bytes([0xB6])*64
                left=support.ExactGuardedView(source,readonly=True,side="start",salt=0x59)
                right=support.ExactGuardedView(destination,side="start",salt=0x73)
                try:
                    actual=support.isolated_call(function,[left.address,64,right.address,64,7,9])
                    assert actual["exit"]==0 and actual["signal"] is None,actual
                    expected=bytearray(right.initial);expected[7:16]=source[7:16]
                    observed=right.observed()
                    changed=[i for i,(a,b) in enumerate(zip(expected,observed)) if a!=b]
                    assert changed and (actual["value"]!=36 or observed!=expected)
                    left.check(source)
                    row.update(detected=True,native=actual,expected_result=36,
                               expected_complete_destination_sha256=sha(bytes(expected)),
                               actual_complete_destination_sha256=sha(observed),
                               mismatch_offsets=changed,normal_native_return=True)
                finally:left.close();right.close()
            report["native_compiler_controls"].append(row);save()
        assert frozen=={str(path.relative_to(ROOT)):sha(path.read_bytes()) for path in paths}
        assert compiled_hashes=={path:sha(path.read_bytes()) for path in compiled_hashes}
        assert bootstrap.validate_compiler(args.compiler_dir)==qualification
        assert views_bootstrap.validate_compiler(args.views_compiler_dir)==old_qualification
        assert kernel_bootstrap.validate_compiler(args.kernel_compiler_dir)==producer_qualification
        assert bootstrap.validate_upstream(args.root)==upstream
        report.update(status="PASS",native_calls=len(report["dynamic_calls"])+len(report["owner_compatibility"]),
                      refusal_count=len(report["compiler_refusals"]),all_sources_and_compilers_reread_unchanged=True,
                      old_profile_outputs_and_refusals_byte_identical=True,
                      complete_canaries_checked_after_every_positive_call=True,
                      all_admitted_object_bytes_sealed_through_linking=True)
    except BaseException as error:
        report["error"]=repr(error)
        raise
    finally:
        save()
    print(json.dumps(dict(status=report["status"],native_calls=report["native_calls"],
                          refusals=report["refusal_count"],controls=len(report["native_compiler_controls"]),
                          legacy=len(report["legacy_comparisons"]),guest_executions=0),sort_keys=True))


if __name__=="__main__":
    main()
