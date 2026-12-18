#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the isolated real eight-object heap coordinator without executing it."""
from __future__ import annotations
import argparse,ast,json,re,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("brk coordinator qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_brk_coordinator as author
import disk_init_anon_coordinator_build_support as caller_support
import disk_init_pmm_build_support as pmm
import disk_init_combined_ownership_build_support as combined
import disk_init_brk_init_build_support as initial
import disk_init_brk_plan_build_support as plan
import disk_init_brk_shadow_build_support as shadow
import disk_init_brk_publish_build_support as publisher
import disk_init_anon_privileged_build_support as privileged
import bootstrap_hia_vm_views as vm
import vm_views_contract as vm_contract
import check_disk_init_boot_stack as stack
from hia_object_snapshot import sealed_objects,verify_originals
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
sha,identity,write_json=publisher.sha,publisher.identity,publisher.write_json
native=publisher.native
unified=pmm.unified
SOURCE=ROOT/"src/disk_init_brk_coordinator.hepta"
ABI=ROOT/"compatibility/disk-init-brk-coordinator-abi.json"
ZERO=ROOT/"src/disk_init_arena_anon_zero.hepta"
SCHEMA="heptakernel.disk-init-brk-coordinator-native-build.v1"
SOURCE_SHA256="bef36698a269c825f2dbf709b18ef0b2f00ceb00a0eb99e95f91e6441ca37134"
ABI_SHA256="f3eb9a682a11fe07ee6392dfbc20a0eb9dc7fd49e2dfa759a107029206828425"
IMPORTS={
 "native_disk_init_combined_ownership":([6,6,6],1,10,2),
 "native_disk_init_brk_init":([6,7,1],1,14,1),
 "native_disk_init_brk_plan":([6,7,1],1,14,1),
 "native_disk_init_brk_finish":([7,6,1],1,14,1),
 "native_disk_init_brk_shadow":([6,7,7],1,14,1),
 "native_disk_init_pmm_pages":([6,7,7],3,14,1),
 "native_disk_init_anon_publish":([6,7,6],1,30,1),
 "native_disk_init_anon_zero":([6,6,6],1,30,1)}
EXPORTS={"native_disk_init_brk_attach":([6,7,1],1,14,0),
         "native_disk_init_brk_syscall":([6,6,7],1,30,0)}
ORDINARY_ORDER=("combined","initial","plan","shadow","pmm_pages")
OBJECT_ORDER=(*ORDINARY_ORDER,"zero","publisher","coordinator")
COMPONENTS={"pmm":pmm,"combined":combined,"initial":initial,"plan":plan,"shadow":shadow,"publisher":publisher}

def source_paths():
    paths={SOURCE,ABI,ZERO,Path(__file__).resolve(),Path(author.__file__).resolve(),author.LEGACY,author.SHARED}
    paths.update(ROOT/"tests"/name for name in ("disk_init_brk_coordinator_reference.py","test_disk_init_brk_coordinator.py"))
    paths.update(ROOT/"compatibility"/name for name in ("hia-toolchain-lock.json","linux-source-lock.json"))
    for module in (*COMPONENTS.values(),privileged,caller_support):
        paths.update(module.source_paths())
    paths.update(vm.input_paths());paths.add(vm.LOCK);paths.update(stack.source_paths())
    pending=[p.resolve() for p in paths if p.suffix==".py"];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file(),path
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+"."+a.name for a in node.names)]
            for name in names:
                suffix=Path(*name.split(".")).with_suffix(".py")
                for candidate in (ROOT/suffix,ROOT/"tools"/suffix,ROOT/"tests"/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted({p.resolve() for p in paths}|seen)

def source_binding():
    raw,wire=SOURCE.read_bytes(),ABI.read_bytes()
    assert sha(raw)==SOURCE_SHA256 and sha(wire)==ABI_SHA256
    authored,contract=author.compose()
    assert authored==raw and wire==(json.dumps(contract,indent=2,sort_keys=True)+"\n").encode()
    assert contract["schema"]=="heptakernel.disk-init-brk-coordinator-abi.v1"
    assert contract["profile"]==vm_contract.PROFILE
    assert contract["metadata"]["records"]==10 and contract["metadata"]["external_calls"]==9
    assert contract["roots"]["attach"]==[32,65600] and contract["roots"]["syscall"]==[12288,12288,40960]
    assert contract["context"]["combined_live"]==[4096,5184]
    assert contract["context"]["combined_stage"]==[12288,5184]
    assert contract["heap"]["window"]==[0x40008000,0x40048000]
    assert contract["transaction"]["private_finish_scalar_is_not_a_physical_receipt"] is True
    assert contract["transaction"]["commit_requires_actual_publisher_return_zero"] is True
    assert contract["transaction"]["no_fallible_external_calls_after_first_hardware_publication"] is True
    assert contract["transaction"]["mapping_changes_refused_before_provider_effects_at_maximum_mapping_epoch"] is True
    assert contract["scope"]==dict(native_compilation_qualified=False,physical_commit_qualified=False,
        guest_executions=0,host_privileged_calls=0,default_syscall_12_route=False,
        all_anonymous_consumers_v2=False,usercopy_v2=False,complete_runtime_stack_qualified=False,
        full_linux_acceptance="HOLD")
    for name,spec in IMPORTS.items():
        assert raw.count(('{"function":"'+name+'"}').encode())==spec[3]
    assert [x.decode() for x in re.findall(rb"^fn ([A-Za-z0-9_]+)\(",raw,re.M)]==contract["source_functions"]
    priv=privileged.source_binding()
    assert Path(privileged.ROOT/privileged.ENTRIES["zero"][0]).resolve()==ZERO
    assert privileged.ENTRIES["zero"][1]=="native_disk_init_anon_zero"
    zero_contract=json.loads(privileged.ABI.read_bytes())["zero"]
    assert zero_contract["root_bytes"]==[64,4096,4096]
    assert zero_contract["write_bytes"]==4096 and zero_contract["all_input_roots_unchanged"] is True
    return dict(source=identity(SOURCE),abi=identity(ABI),author=identity(Path(author.__file__)),
        contract=contract,selected_zero_source=identity(ZERO),selected_zero_abi=identity(privileged.ABI),
        zero_source_binding=priv,full_original_component_sources_unchanged=True)

def _freeze(output):
    inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
    for name,row in inputs.items():
        path=output/"inputs"/name;path.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes();assert sha(raw)==row["sha256"];path.write_bytes(raw)
    return inputs

def _artifacts(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
        if p.is_file() and p!=output/"report.json"}

def _zero_compile(output,compiler,tools):
    row=native._compile_standalone(output,ZERO.read_bytes(),compiler,"native_disk_init_anon_zero",tools)
    row["original_source"]=identity(ZERO)
    row["source_body_unchanged"]=True
    return row

def _verify_zero(row,compiler):
    assert row["export"]=="native_disk_init_anon_zero" and row["compiler"]==compiler
    assert row["original_source"]==identity(ZERO) and row["source_body_unchanged"] is True
    assert row["source"]==identity(row["source"]["path"])
    assert Path(row["source"]["path"]).read_bytes()==ZERO.read_bytes()
    assert row["native"]==identity(row["native"]["path"])
    raw=Path(row["native"]["path"]).read_bytes();named=Path(row["path"]).read_bytes()
    assert sha(named)==row["object_sha256"] and row["empty_path_identical_compiles"]==2
    assert row["adaptation"]=="public ELF symbol name only"
    assert native.disk.native_binding(raw,named,row["export"])==row["native_binding"]
    parent=Path(row["path"]).parent
    for index in range(2):
        assert (parent/f"compile-{index}.stdout").read_bytes()==raw
        assert (parent/f"compile-{index}.stderr").read_bytes()==b""
    assert not (parent/"undefined.stdout").read_bytes().strip()
    parsed=elf(named)
    assert not any(s["size"] for s in parsed["sections"].values() if s["type"] in (4,9))
    assert not any(k.startswith(".hia.") for k in parsed["sections"])
    return row

def _caller_verify(row,compiler):
    assert row["compiler"]==compiler and row["source"]==identity(row["source"]["path"])
    assert row["source_sha256"]==SOURCE_SHA256
    assert Path(row["source"]["path"]).read_bytes()==SOURCE.read_bytes()
    raw=Path(row["path"]).read_bytes();observed=vm_contract.inspect_object(raw,imports=IMPORTS,exports=EXPORTS)
    assert sha(raw)==row["object_sha256"]==observed["object_sha256"]
    assert row["contract"]==observed and row["text_bytes"]==observed["text_bytes"]
    assert row["empty_PATH_identical_compiles"]==2 and row["actual_privileged_executions"]==0
    for index in range(2):
        assert (Path(row["path"]).parent/f"compile-{index}.stdout").read_bytes()==raw
        assert (Path(row["path"]).parent/f"compile-{index}.stderr").read_bytes()==b""
    return observed

def _rows(components,zero,caller):
    return dict(combined=components["combined"]["objects"]["ownership"],
        initial=components["initial"]["caller"],plan=components["plan"]["caller"],
        shadow=components["shadow"]["caller"],pmm_pages=components["pmm"]["objects"]["pages"],
        zero=zero,publisher=components["publisher"]["caller"],coordinator=caller)

def _ordinary_gate_readback(output,graph,paths,hashes):
    payloads=[Path(p).read_bytes() for p in paths]
    assert [sha(raw) for raw in payloads]==hashes
    records=[r for p in paths for r in abi_records(Path(p))]
    assert len(payloads)==5 and len(records)==6
    assert all(r["kind"]==2 and r["contract"]==1 and r["calls"]==0 for r in records)
    expected={n for n in IMPORTS if n not in vm_contract.TERMINALS}
    assert {r["name"] for r in records}==expected
    packet=(output/"bundle.bin").read_bytes();answer=(output/"gate-output.bin").read_bytes()
    workspace=(output/"gate-workspace.bin").read_bytes();gate=graph["prelink"]
    assert packet==unified.bundle(payloads)
    assert len(answer)==256 and answer[:8]==b"HIALVO01"
    assert struct.unpack_from("<3Q",answer,8)==(5,6,0)
    order=list(struct.unpack_from("<5Q",answer,32))
    assert sorted(order)==list(range(5)) and answer[72:]==bytes(184)
    assert (gate["code"],gate["objects"],gate["records"],gate["relocations"],gate["object_capacity"])==(0,5,6,0,24)
    assert gate["order"]==order and gate["admitted_object_sha256"]==hashes
    assert gate["input_sha256"]==sha(packet) and gate["output_sha256"]==sha(answer)
    assert gate["workspace_sha256"]==sha(workspace)
    assert gate["complete_readonly_input_unchanged"] is True and gate["immutable_link_inputs"] is True
    linked=graph["linked"];library=Path(linked["path"])
    assert sha(library.read_bytes())==linked["shared_sha256"]
    caller_support.linked_object_bindings(payloads,library)
    final=elf(library.read_bytes())
    assert final["sections"][".hia.abi"]["data"]==b"".join(elf(raw)["sections"][".hia.abi"]["data"] for raw in payloads)
    return records

def native_binding(rows,library):
    payloads=[Path(rows[name]["path"]).read_bytes() for name in OBJECT_ORDER]
    assert [sha(raw) for raw in payloads]==[rows[name]["object_sha256"] for name in OBJECT_ORDER]
    final=elf(Path(library).read_bytes())
    bound=caller_support.linked_object_bindings(payloads,library)
    assert len(bound)==8
    vm_bound=vm_contract.linked_binding(payloads[-1],library,imports=IMPORTS,exports=EXPORTS)
    ordinary=[r for name in ORDINARY_ORDER for r in abi_records(Path(rows[name]["path"]))]
    caller=vm_contract.inspect_object(payloads[-1],imports=IMPORTS,exports=EXPORTS)
    providers=vm_contract.bind_ordinary_providers(caller,ordinary)
    assert len(providers)==6
    expected_abi=b"".join(elf(raw)["sections"][".hia.abi"]["data"] for raw in payloads[:5])
    assert final["sections"][".hia.abi"]["data"]==expected_abi
    assert final["sections"][".hia.vabi"]["data"]==elf(payloads[-1])["sections"][".hia.vabi"]["data"]
    metadata={name:dict(bytes=row["size"],sha256=sha(row["data"])) for name,row in final["sections"].items() if name.startswith(".hia.")}
    assert set(metadata)=={".hia.abi",".hia.vabi"}
    exports={r["name"] for r in ordinary}|set(vm_contract.TERMINALS)|set(EXPORTS)
    assert {n for n,r in final["symbols"].items() if r["info"]==18 and r["section"]!=0}==exports
    assert not any(r["section"]==0 and r["info"] in (16,18) and name for name,r in final["symbols"].items())
    return dict(object_order=list(OBJECT_ORDER),object_sha256=[sha(raw) for raw in payloads],
        all_object_text=bound,coordinator=vm_bound,ordinary_provider_bindings=providers,
        metadata=metadata,all_eight_raw_objects_and_full_text_bound=True,
        only_original_rel32_call_fields_relocated=True,original_contracts_preserved=True,
        privileged_terminals_not_promoted_to_ordinary_gate=True,subject_native_calls=0)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    text=parsed["sections"][".text"];symbols={n:r["value"] for n,r in parsed["symbols"].items()}
    decoder=Path(shutil.which("objdump") or "").resolve();assert decoder.is_file()
    decoder_id=identity(decoder);instructions=stack.decode(text["data"],text["address"],decoder)
    analyzer=stack.Analyzer(instructions,[(text["address"],text["address"]+text["size"])],symbols,-1,65536)
    measured={n:analyzer.function(symbols[n]) for n in EXPORTS};policy=stack.load_policy()
    worst=max(EXPORTS,key=lambda n:measured[n]["bytes"])
    one_call=measured[worst]["bytes"]+8
    required=one_call*policy["minimum_capacity_multiple"]+policy["additional_reserve_bytes"]
    assert identity(library)==before and identity(decoder)==decoder_id
    assert required<=65536
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),
        decoder=decoder_id,exports={n:dict(bytes=r["bytes"],with_call_return=r["bytes"]+8,
            critical_chain=r["chain"]) for n,r in measured.items()},
        maximum_export=worst,maximum_with_call_return_bytes=one_call,required_stack_bytes=required,
        fixed_stack_bytes=65536,complete_eight_object_component_measured=True,
        full_runtime_stack_proved=False,actual_syscall_entry_glue_not_included=True,
        reachable_functions=len(analyzer.functions),reachable_instructions=len(analyzer.decoded_reachable))

def _load_components(report):
    assert set(report["component_reports"])==set(COMPONENTS)
    result={}
    for name,module in COMPONENTS.items():
        item=report["component_reports"][name]
        assert identity(item["path"])==item
        value=json.loads(Path(item["path"]).read_bytes())
        assert value["status"]=="COMPILED"
        module.verify(value);result[name]=value
    return result

def build(output,args):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="COMPILING",output=str(output),component_reports={},
        runtime_qualified=False,physical_commit_qualified=False,ordinary_execution_qualified=False,
        subject_native_calls=0,privileged_host_calls=0,guest_executions=0,linux_brk_calls=0,
        default_syscall_12_route=False,full_runtime_stack_proved=False,
        all_anonymous_consumers_v2=False,usercopy_v2=False,full_linux_acceptance="HOLD")
    try:
        report["binding"]=source_binding()
        report["source_inputs"]=_freeze(output)
        vm_dir=Path(args.vm_views_compiler_dir).resolve()
        report["vm_compiler_qualification"]=vm.validate_compiler(vm_dir)
        report["vm_compiler"]=identity(vm_dir/"compiler-rebuilt-2")
        report["caller"]=caller_support.compile_source(output/"coordinator",vm_dir/"compiler-rebuilt-2",
            SOURCE.read_bytes(),imports=IMPORTS,exports=EXPORTS,name="brk-coordinator")
        _caller_verify(report["caller"],report["vm_compiler"])
        components={}
        operations=(
            ("pmm",lambda:pmm.build(output/"pmm",args)),
            ("combined",lambda:combined.build(output/"combined",args)),
            ("initial",lambda:initial.build(output/"initial",core_compiler=args.core_compiler,
                disjoint_compiler_dir=args.disjoint_compiler_dir)),
            ("plan",lambda:plan.build(output/"plan",core_compiler=args.core_compiler,
                disjoint_compiler_dir=args.disjoint_compiler_dir)),
            ("shadow",lambda:shadow.build(output/"shadow",core_compiler=args.core_compiler,
                disjoint_compiler_dir=args.disjoint_compiler_dir)),
            ("publisher",lambda:publisher.build(output/"publisher",kernel_compiler_dir=args.kernel_compiler_dir)))
        for name,operation in operations:
            value=operation();assert value["status"]=="COMPILED"
            components[name]=value
            report["component_reports"][name]=identity(output/name/"report.json")
        pub=components["publisher"]
        tools={name:Path(pub["tools"][name]["path"]) for name in ("ld","nm","objcopy","objdump")}
        report["tools"]={name:identity(path) for name,path in tools.items()}
        assert report["tools"]==pub["tools"]
        report["kernel_compiler"]=pub["compiler"]
        report["kernel_compiler_qualification"]=pub["compiler_qualification"]
        report["core_compiler"]=identity(args.core_compiler)
        report["zero"]=_zero_compile(output/"zero",Path(pub["compiler"]["path"]),tools)
        _verify_zero(report["zero"],report["kernel_compiler"])
        rows=_rows(components,report["zero"],report["caller"])
        report["selected_objects"]={name:dict(path=row["path"],sha256=row["object_sha256"]) for name,row in rows.items()}
        ordinary_paths=[rows[name]["path"] for name in ORDINARY_ORDER]
        ordinary_hashes=[rows[name]["object_sha256"] for name in ORDINARY_ORDER]
        admission=output/"ordinary-admission";admission.mkdir()
        report["ordinary_graph"]=unified.admit_and_link(Path(args.core_compiler).resolve(),admission,
            list(map(Path,ordinary_paths)),exported="native_disk_init_brk_plan",
            expected_object_sha256=ordinary_hashes)
        _ordinary_gate_readback(admission,report["ordinary_graph"],ordinary_paths,ordinary_hashes)
        paths=[rows[name]["path"] for name in OBJECT_ORDER]
        hashes=[rows[name]["object_sha256"] for name in OBJECT_ORDER]
        library=output/"brk-coordinator-real.so"
        with sealed_objects(paths,hashes) as snapshot:
            native._run(output,"link",[tools["ld"],"-shared","--no-undefined","-Bsymbolic",
                "-z","noexecstack","--build-id=none","-o",library,*snapshot["paths"]],
                pass_fds=snapshot["descriptors"])
            assert [path.read_bytes() for path in snapshot["paths"]]==snapshot["payloads"]
            report["native_text_binding"]=native_binding(rows,library)
            verify_originals(paths,snapshot["payloads"])
            report["sealed_snapshot"]=dict(object_sha256=snapshot["sha256"],seal_mask=snapshot["seals"],
                linker_consumed_exact_immutable_objects=True,originals_read_back_unchanged=True)
        report["library"]=identity(library)
        report["stack"]=measure_stack(library)
        report.update(native_object_count=8,ordinary_selected_object_count=5,
            ordinary_selected_abi_records=6,caller_contract=3,caller_abi_records=10,
            caller_external_relocations=9,actual_selected_privileged_terminals=2,
            all_source_and_native_text_bound=True,status="COMPILED")
        report["artifacts"]=_artifacts(output)
        verify(json.loads(json.dumps(report)))
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:write_json(output/"report.json",report)
    return report

def verify(report):
    assert report["schema"]==SCHEMA and report["status"]=="COMPILED"
    assert report["binding"]==source_binding()
    output=Path(report["output"]).resolve()
    expected={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
    assert report["source_inputs"]==expected
    for name,row in expected.items():
        assert sha((output/"inputs"/name).read_bytes())==row["sha256"]
    for name in ("vm_compiler","kernel_compiler","core_compiler"):
        assert identity(report[name]["path"])==report[name]
    for row in report["tools"].values():assert identity(row["path"])==row
    assert report["core_compiler"]["sha256"]==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
    assert vm.validate_compiler(Path(report["vm_compiler"]["path"]).parent)==report["vm_compiler_qualification"]
    assert native.kernel.validate_compiler(Path(report["kernel_compiler"]["path"]).parent)==report["kernel_compiler_qualification"]
    components=_load_components(report)
    assert components["publisher"]["compiler"]==report["kernel_compiler"]
    assert components["publisher"]["compiler_qualification"]==report["kernel_compiler_qualification"]
    assert components["publisher"]["tools"]==report["tools"]
    assert components["pmm"]["compiler_identities"]["core"]==report["core_compiler"]
    _verify_zero(report["zero"],report["kernel_compiler"])
    _caller_verify(report["caller"],report["vm_compiler"])
    rows=_rows(components,report["zero"],report["caller"])
    assert set(rows)==set(OBJECT_ORDER)
    assert report["selected_objects"]=={n:dict(path=r["path"],sha256=r["object_sha256"]) for n,r in rows.items()}
    ordinary_paths=[rows[n]["path"] for n in ORDINARY_ORDER]
    ordinary_hashes=[rows[n]["object_sha256"] for n in ORDINARY_ORDER]
    records=_ordinary_gate_readback(output/"ordinary-admission",report["ordinary_graph"],ordinary_paths,ordinary_hashes)
    assert len(records)==6
    library=report["library"]["path"]
    assert identity(library)==report["library"] and Path(library)==output/"brk-coordinator-real.so"
    assert native_binding(rows,library)==report["native_text_binding"]
    assert measure_stack(library)==report["stack"]
    paths=[rows[n]["path"] for n in OBJECT_ORDER];hashes=[rows[n]["object_sha256"] for n in OBJECT_ORDER]
    with sealed_objects(paths,hashes) as snapshot:
        assert report["sealed_snapshot"]==dict(object_sha256=snapshot["sha256"],seal_mask=snapshot["seals"],
            linker_consumed_exact_immutable_objects=True,originals_read_back_unchanged=True)
        verify_originals(paths,snapshot["payloads"])
    assert report["artifacts"]==_artifacts(output)
    for key,value in dict(native_object_count=8,ordinary_selected_object_count=5,ordinary_selected_abi_records=6,
        caller_contract=3,caller_abi_records=10,caller_external_relocations=9,actual_selected_privileged_terminals=2).items():
        assert type(report[key]) is int and report[key]==value
    assert report["all_source_and_native_text_bound"] is True
    for key in ("runtime_qualified","physical_commit_qualified","ordinary_execution_qualified",
        "default_syscall_12_route","full_runtime_stack_proved","all_anonymous_consumers_v2","usercopy_v2"):
        assert report[key] is False
    for key in ("subject_native_calls","privileged_host_calls","guest_executions","linux_brk_calls"):
        assert type(report[key]) is int and report[key]==0
    assert report["full_linux_acceptance"]=="HOLD"
    return report

def verify_saved(path):
    path=Path(path).resolve();before=identity(path)
    report=json.loads(path.read_bytes());verify(report)
    assert identity(path)==before
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("output","core-compiler","kernel-compiler-dir","views-compiler-dir",
                 "disjoint-compiler-dir","vm-views-compiler-dir"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();report=build(args.output,args)
    print(json.dumps(dict(status=report["status"],native_objects=8,ordinary_gate_objects=5,
        required_component_stack=report["stack"]["required_stack_bytes"],subject_native_calls=0,
        privileged_host_calls=0,guest_executions=0,physical_commit_qualified=False),sort_keys=True))
if __name__=="__main__":main()
