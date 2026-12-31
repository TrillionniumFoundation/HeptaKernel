#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the original correct runtime105 ELF64/ELF32 files without executing them."""
from pathlib import Path
import argparse,hashlib,json,sys,traceback
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import build_disk_init_user_entry_runtime_v1 as runtime
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def run(inputs,failure,output):
    inputs,failure,output=map(lambda p:Path(p).resolve(),(inputs,failure,output))
    for root in (ROOT,inputs,failure):
        assert not output.is_relative_to(root) and not root.is_relative_to(output)
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema="heptakernel.disk-init-user-entry-image-text-regression.v1",status="FAIL",
        checks=[],new_native_subject_calls=0,new_hia_compiler_invocations=0,new_guest_executions=0,
        new_image_links=0,modified_input_files=0,full_runtime_composition_verified=False,
        runtime_qualified=False,full_linux_acceptance="HOLD")
    def passed(name):report["checks"].append(dict(name=name,status="PASS"))
    try:
        receipt=json.loads((inputs/"report.json").read_bytes())
        assert receipt["schema"]=="heptakernel.runtime105-failure-diagnostic-inputs.v1"
        assert receipt["all_selected_payloads_and_modes_checked"] is True
        assert receipt["source_run"]==52903257961
        assert receipt["archive_sha256"]=="c400fa575aa699274792beaca8eae1600dea00cdb4b64b22a1cbd63b0de49ac3"
        before={}
        for name,row in receipt["selected_files"].items():
            p=inputs/name
            assert p.resolve().is_relative_to(inputs) and not p.is_symlink() and row["kind"]=="file"
            item=identity(p)
            assert (item["bytes"],item["sha256"])==(row["bytes"],row["sha256"])
            assert p.stat().st_mode&0o777==row["mode"]
            before[str(p)]=item
        failed=failure/"entry/runtime105/report.json"
        trace=failure/"entry/compose-runtime105.stderr"
        assert identity(failed)["sha256"]=="81edea85e80ff53891f0f9cd479b68cef2007784b3d78eb13b84f99aa3da8573"
        assert identity(trace)["sha256"]=="484f4edfaca0478b84800b19c2aa5a28d7dc5e7d4999cf3a18b96aecd1ab16ec"
        original=json.loads(failed.read_bytes());assert original["status"]=="FAIL"
        assert "component.native.text_binding" in trace.read_text()
        before.update({str(p):identity(p) for p in (failed,trace,inputs/"report.json")})
        native=json.loads((inputs/"entry/user-entry-component/build/report.json").read_bytes())
        assert native["schema"]==runtime.component.native.SCHEMA and native["status"]=="COMPILED"
        obj=inputs/"entry/user-entry-component/build/objects/user-entry.o"
        linked=inputs/"entry/runtime105/guest.elf";image=inputs/"entry/runtime105/guest32.elf"
        assert identity(obj)["sha256"]==native["native"]["object_sha256"]
        readers={}
        for name,path in (
            ("tests/disk_init_user_entry_build_support_v1.py",runtime.component.native.__file__),
            ("tests/hia_link_scalar_support.py",runtime.component.native.elf.__code__.co_filename)):
            actual=identity(path);saved=native["source_inputs"][name]
            assert (actual["bytes"],actual["sha256"])==(saved["bytes"],saved["sha256"])
            readers[name]=actual
        passed("original-component-and-ELF64-parser-unchanged")
        assert linked.read_bytes()[:6]==b"\x7fELF\x02\x01"
        assert image.read_bytes()[:6]==b"\x7fELF\x01\x01"
        old64=runtime.component.native.text_binding(obj,linked)
        passed("original-reader-accepts-original-ELF64")
        try:runtime.component.native.text_binding(obj,image)
        except AssertionError as error:
            last=traceback.extract_tb(error.__traceback__)[-1]
            assert Path(last.filename).resolve()==Path(runtime.component.native.elf.__code__.co_filename).resolve()
            assert last.name=="elf" and last.lineno==runtime.component.native.elf.__code__.co_firstlineno+1
            report["old_ELF32_failure"]="".join(traceback.format_exception(error))
        else:raise AssertionError("Original reader unexpectedly accepted ELF32")
        passed("exact-old-failure-reproduced-on-correct-ELF32")
        new64=runtime.image_text_binding(obj,linked);assert new64==old64
        passed("new-ELF64-binding-identical-to-old")
        new32=runtime.image_text_binding(obj,image);assert new32==dict(old64,library=identity(image))
        passed("new-ELF32-binds-same-complete-object")
        obj_data=runtime.component.native.elf(obj.read_bytes())
        metadata=[]
        for p,bits,bound in ((linked,64,new64),(image,32,new32)):
            final=runtime.native.image_elf(p.read_bytes());assert final["bits"]==bits
            meta=final["sections"][runtime.SECTION]
            assert (meta["type"],meta["flags"],meta["alignment"])==(1,0,8)
            assert meta["data"]==obj_data["sections"][".hia.abi"]["data"]
            assert final["symbols"][runtime.EXPORT]["value"]-obj_data["symbols"][runtime.EXPORT]["value"]==bound["text_base"]
            metadata.append(dict(bits=bits,bytes=meta["size"],sha256=hashlib.sha256(meta["data"]).hexdigest()))
        passed("complete-object-export-and-metadata-in-both-images")
        for name,row in before.items():assert identity(name)==row
        passed("all-original-inputs-and-failed-evidence-unchanged")
        report.update(status="PASS",completed_checks=len(report["checks"]),input_readback=before,
            original_component_readers=readers,python=identity(sys.executable),test_source=identity(__file__),
            runtime_builder=identity(runtime.__file__),image_bindings={"64":new64,"32":new32},metadata=metadata)
        assert report["completed_checks"]==7
    except BaseException as error:
        report["error"]=repr(error);raise
    finally:(output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    return report
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("inputs","failure","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();r=run(a.inputs,a.failure,a.output)
    print(json.dumps({k:r[k] for k in ("schema","status","completed_checks","new_native_subject_calls",
        "new_hia_compiler_invocations","new_guest_executions","full_runtime_composition_verified",
        "full_linux_acceptance")},sort_keys=True))
if __name__=="__main__":main()
