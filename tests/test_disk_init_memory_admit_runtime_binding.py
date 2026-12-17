#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check memory-admission native, executable, and predecessor bindings."""
from __future__ import annotations
import argparse,json,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory-admission runtime proof requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import build_disk_init_runtime as runtime
import disk_init_memory_admit_runtime_build_support as owner

PROGRESS_KIND='hia-boot-progress-v1'


def memory_admit_layer(current):
    if current["schema"]==owner.SCHEMA:
        return current
    receipt=current["preserved_memory_admit_runtime_report"]
    raw=Path(receipt["path"]).read_bytes()
    assert len(raw)==receipt["bytes"] and owner.sha(raw)==receipt["sha256"]
    layer=json.loads(raw)
    assert layer["schema"]==owner.SCHEMA
    return layer


def reject(name,action,controls):
    try:
        action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status="REJECT",exception=type(error).__name__))
    else:
        raise AssertionError(("changed binding accepted",name))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema="heptakernel.disk-init-memory-admit-runtime-binding-test.v1",
        status="FAIL",native_executions=0,qemu_boots=0,runtime_qualified=False,
        output=str(out),runtime_report=owner.identity(args.runtime_report.resolve()))
    try:
        built=json.loads(args.runtime_report.read_bytes())
        runtime.verify_runtime(built)
        layer=memory_admit_layer(built["native"]);owner.verify_build(layer)
        assert layer["linked_object_count"]==81
        predecessor=owner.read_preserved_runtime(layer)
        assert predecessor["linked_object_count"]==80
        assert layer["object_sha256"][:80]==predecessor["object_sha256"]
        assert layer["memory_admit"]["graph"]["prelink"]["object_capacity"]==24
        assert layer["memory_admit"]["graph"]["prelink"]["records"]==9
        assert layer["memory_admit"]["graph"]["prelink"]["relocations"]==4
        symbols=built["physical_binding"]["symbols"]
        paths=[Path(built["executable"][key]["path"]) for key in ("linked","image")]
        binding=runtime.memory_admit_binding(*paths,symbols,expected_progress_kind=PROGRESS_KIND)
        assert binding==built["native_memory_admit_binding"]
        assert runtime.memory_start_binding(*paths,symbols,expected_progress_kind=PROGRESS_KIND)==built["native_memory_start_binding"]
        physical=runtime.physical_binding(paths[0])
        assert physical==built["physical_binding"]
        assert [row["bytes"] for row in physical["native_memory_admit_views"]]==[
            1048576,0x5df000-symbols["__kernel_end"],184240]
        assert physical["native_memory_admit_preserved_regions"]==[[0,48],[56,104],[176,167680]]
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        native_rows=[owner.memory_admit_text_binding(layer,image) for image in parsed]
        assert native_rows[0]==native_rows[1]
        controls=[]
        for name,change in (
            ("missing-predecessor",lambda x:x.pop("preserved_memory_start_runtime_report")),
            ("predecessor-sha",lambda x:x["preserved_memory_start_runtime_report"].update(sha256="0"*64)),
            ("predecessor-bytes",lambda x:x["preserved_memory_start_runtime_report"].update(
                bytes=x["preserved_memory_start_runtime_report"]["bytes"]+1)),
            ("predecessor-path",lambda x:x["preserved_memory_start_runtime_report"].update(
                path=str(out/"wrong-report.json"))),
            ("embedded-predecessor",lambda x:x.update(preserved_memory_start_runtime_native={})),
            ("predecessor-storage",lambda x:x.update(memory_admit_predecessor_storage="unchecked-json"))):
            altered=dict(layer)
            altered["preserved_memory_start_runtime_report"]=dict(layer["preserved_memory_start_runtime_report"])
            change(altered)
            reject(name,lambda:owner.read_preserved_runtime(altered),controls)
        targets=[
            ("rsp-register",symbols["memory_rsp_capture_site"]+2),
            ("rsp-runtime-root",symbols["memory_rsp_observe_arguments_site"]+6),
            ("low-base",symbols["memory_arguments_site"]),
            ("low-length",symbols["memory_arguments_site"]+3),
            ("extra-base",symbols["memory_arguments_site"]+10),
            ("extra-limit",symbols["memory_arguments_site"]+15),
            ("extra-subtraction",symbols["memory_arguments_site"]+20),
            ("startup-base",symbols["memory_arguments_site"]+25),
            ("startup-length",symbols["memory_arguments_site"]+31),
            ("coordinator-target",symbols["memory_call_site"]+1),
            ("full-width-result-test",symbols["memory_call_return"]),
            ("refusal-branch",symbols["memory_call_return"]+5)]
        for image_index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();text=image["sections"][".text"]
            for label,address in targets:
                raw=bytearray(original);offset=text["offset"]+address-text["address"]
                assert text["offset"]<=offset<text["offset"]+text["size"]
                raw[offset]^=1
                mutant=out/(str(image["bits"])+"-"+label+".elf");mutant.write_bytes(raw)
                pair=list(paths);pair[image_index]=mutant
                reject(str(image["bits"])+"-"+label,
                       lambda:runtime.memory_admit_binding(*pair,symbols,expected_progress_kind=PROGRESS_KIND),controls)
            native_address=native_rows[image_index]["text_base"]
            raw=bytearray(original);offset=text["offset"]+native_address-text["address"];raw[offset]^=1
            mutant=out/(str(image["bits"])+"-native-body.elf");mutant.write_bytes(raw)
            reject(str(image["bits"])+"-native-body",
                   lambda:owner.memory_admit_text_binding(layer,runtime.elf(mutant.read_bytes())),controls)
        assert len(controls)==32
        assert owner.identity(args.runtime_report.resolve())==report["runtime_report"]
        for key,path in zip(("linked","image"),paths,strict=True):
            assert owner.identity(path)==built["executable"][key]
        report.update(status="PASS",controls=controls,rejected_controls=len(controls),
            native_object_count=81,preserved_predecessor_objects=80,closed_graph_objects=5,
            boot_progress_kind=PROGRESS_KIND,
            closed_graph_abi_records=9,closed_graph_relocations=4,gate_capacity=24,
            predecessor_report=layer["preserved_memory_start_runtime_report"],
            memory_admit_binding=binding,physical_views=physical["native_memory_admit_views"],
            native_text_binding=native_rows[0],
            originals_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:
        report["error"]=repr(error);raise
    finally:
        owner.write_json(out/"report.json",report)
    print(json.dumps({key:report[key] for key in
        ("status","native_object_count","preserved_predecessor_objects","rejected_controls","qemu_boots")}))


if __name__=="__main__":
    main()

