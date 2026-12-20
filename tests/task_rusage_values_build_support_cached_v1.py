#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Generated cached-observers.v1; predecessor: tests/task_rusage_values_build_support.py
"""Build/recheck the isolated ordinary-buffer rusage value object."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,shutil,struct,sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Resource-value qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import check_stack_unsigned_core_arithmetic as stack
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
import hia_import_heads_cache_v1 as import_cache

SOURCE=ROOT/"src/task_rusage_values.hepta"
ABI=ROOT/"compatibility/task-rusage-values-abi.json"
AUTHOR=ROOT/"tools/author_task_rusage_values.py"
DOC=ROOT/"docs/native-task-rusage-values.md"
ORACLE=ROOT/"tests/task_rusage_values_oracle.py"
HOST=ROOT/"tests/test_task_rusage_values.py"
HOST_DOC=ROOT/"docs/native-task-rusage-values-host.md"
MAKE=ROOT/"tools/task_rusage_values.mk"
EXPORTS=("native_task_rusage_normalize_sample","native_task_rusage_merge","native_task_rusage_snapshot")
FUNCTIONS=EXPORTS+("rr_valid","rr_time_seconds","rr_time_microseconds","rr_read64","rr_write64")
RECORDS=[
    [EXPORTS[0],2,[6,7],1,14,4,0,1],
    [EXPORTS[1],2,[6,6,7],1,14,6,0,1],
    [EXPORTS[2],2,[6,7],1,14,4,0,1],
]
METADATA_BYTES=32+320*len(RECORDS)
SCHEMA="heptakernel.task-rusage-values-native.cached-observers.v1"
PINS={
    "src/task_rusage_values.hepta":"037eba66890910ecf296688865dc14f69cbcdb2330ae73d28189d72e11ebf27f",
    "compatibility/task-rusage-values-abi.json":"9a7d2726b0a7f862f17f2d8db13fd82cfca2e7fdd7a00b5bd6ea76a6df84627a",
    "tools/author_task_rusage_values.py":"ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3",
    "docs/native-task-rusage-values.md":"f01f5822d66b6f96016a57523b59d5377255417c687730a760184548896f2d1c",
    "tests/task_rusage_values_oracle.py":"4484745731d9eca668d96055649b8e77cbeb4e81855a0bde2fe8386346560908",
    "tools/check_stack_unsigned_core_arithmetic.py":"a970feef82e987e6609af29762c49e18b08ceae23c2cbbdcfa4427b3f16d6af5",
}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write_json(path,value):
    path=Path(path);raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
    temporary=path.with_name(path.name+".writing")
    with temporary.open("wb")as stream:
        stream.write(raw);stream.flush()
        import os
        os.fsync(stream.fileno())
    temporary.replace(path)
    assert path.read_bytes()==raw

def source_paths():
    """Fresh file existence and raw bytes; closure is never a fixed count."""
    paths={SOURCE,ABI,AUTHOR,DOC,ORACLE,HOST,HOST_DOC,MAKE,Path(__file__).resolve()}
    paths.update(disjoint.input_paths())
    paths.update(linking.prelink_input_paths())
    paths.update(stack.source_paths())
    paths.update(ROOT/name for name in PINS)
    paths.update(import_cache.provenance_paths(ROOT,Path(__file__)))
    pending=[path for path in paths if path.suffix==".py"]
    seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        seen.add(path)
        assert path.is_relative_to(ROOT)and path.is_file()and not path.is_symlink()
        raw=path.read_bytes();names=set(import_cache.import_heads(path,raw,filename=str(path)))
        for name in names:
            for directory in (ROOT,ROOT/"tests",ROOT/"tools"):
                candidate=directory/(name+".py")
                if candidate.is_file():
                    assert candidate.resolve().is_relative_to(ROOT)and not candidate.is_symlink()
                    paths.add(candidate);pending.append(candidate)
    for path in paths:assert path.is_file()and path.resolve().is_relative_to(ROOT)and not path.is_symlink()
    return sorted({path.resolve()for path in paths})

def source_binding():
    pinned={}
    for name,want in PINS.items():
        raw=(ROOT/name).read_bytes();assert sha(raw)==want,(name,sha(raw))
        pinned[name]=identity(ROOT/name)
    raw=SOURCE.read_bytes();contract=json.loads(ABI.read_bytes())
    assert raw.endswith(b"\n")and not raw.endswith(b"\n\n")
    assert raw.splitlines()[0]==b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"
    assert tuple(re.findall(rb"^fn ([A-Za-z_][A-Za-z0-9_]*)",raw,re.M))==tuple(n.encode()for n in FUNCTIONS)
    assert re.findall(rb"^exports\(([^\n]*)\)",raw,re.M)==[",".join(EXPORTS).encode()]
    assert not re.search(rb"^imports?\b",raw,re.M)
    assert contract["schema"]=="heptakernel.task-rusage-values-abi.v1"
    assert contract["version"]==1 and contract["profile"]=="hepta.hia.program.disjoint.v1"
    assert contract["source"]=="src/task_rusage_values.hepta"
    assert contract["source_identity"]["sha256"]==sha(raw)and contract["imports"]==[]
    assert contract["exports"]==[
        dict(name=EXPORTS[0],parameters=["readbuf","mutbuf"],root_bytes=[96,88],result="u64",effects=["read","write","trap"]),
        dict(name=EXPORTS[1],parameters=["readbuf","readbuf","mutbuf"],root_bytes=[88,88,88],result="u64",effects=["read","write","trap"]),
        dict(name=EXPORTS[2],parameters=["readbuf","mutbuf"],root_bytes=[88,144],result="u64",effects=["read","write","trap"])]
    for key,expected in (("sample",96),("raw_record",88),("rusage",144)):
        assert contract[key]["bytes"]==expected
        assert [r["offset"]for r in contract[key]["words"]]==list(range(0,expected,8))
    assert contract["rusage"]["zero_words"]==[5,6,7,10,13,14,15]
    assert contract["aggregate"]["maximum_field"]=="maxrss_pages"
    assert contract["aggregate"]["sum_semantics"]=="addition modulo 2^64"
    assert contract["aggregate"]["page_shift_must_match"]is True
    assert contract["status"]["success"]==0 and contract["status"]["invalid_record_or_shape_u64"]==(1<<64)-22
    assert contract["qualification"]["syscall_complete"]is False
    assert contract["qualification"]["native_executed"]is False
    policy=stack.load_policy()
    assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
    return dict(cached_observer=import_cache.generation_binding(ROOT,Path(__file__)),pinned_sources=pinned,contract=contract,metadata_bytes=METADATA_BYTES,
                expected_records=RECORDS,stack_policy=identity(stack.POLICY),
                scope="Supplied numeric accounting values only; no real task sampling or syscall qualification")

def save_inputs(output):
    output=Path(output)
    rows={str(path.relative_to(ROOT)):identity(path)for path in source_paths()}
    for name,row in rows.items():
        raw=(ROOT/name).read_bytes();assert len(raw)==row["bytes"]and sha(raw)==row["sha256"]
        path=output/"inputs"/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    return rows

def verify_inputs(output,rows):
    assert set(rows)=={str(path.relative_to(ROOT))for path in source_paths()}
    reparse={str(Path(__file__).resolve().relative_to(ROOT)),str(HOST.relative_to(ROOT)),"tests/task_rusage_values_build_support.py"}
    ast_rows={}
    for name,row in rows.items():
        assert identity(ROOT/name)==row
        saved=(Path(output)/"inputs"/name).read_bytes();current=(ROOT/name).read_bytes()
        assert current==saved and len(saved)==row["bytes"]and sha(saved)==row["sha256"]
        if name in reparse:
            tree=ast.parse(current,filename=str(ROOT/name))
            ast_rows[name]=sha(ast.dump(tree,include_attributes=False).encode())
    assert set(ast_rows)==reparse
    return dict(current_source_count=len(rows),fresh_critical_ASTs=ast_rows,current_and_saved_bytes_equal=True)

def tools_binding():
    rows={"python":identity(Path(sys.executable))}
    for name in ("ld","nm","objdump"):
        path=shutil.which(name);assert path,name
        rows[name]=identity(path)
    return rows

def inspect_object(row):
    raw=Path(row["path"]).read_bytes();assert sha(raw)==row["object_sha256"]
    assert raw[:6]==b"\x7fELF\x02\x01"and struct.unpack_from("<HHI",raw,16)==(1,62,1)
    parsed=elf(raw);text=parsed["sections"][".text"]
    assert (text["size"],sha(text["data"]))==(row["text_bytes"],row["text_sha256"])
    exports={name:symbol for name,symbol in parsed["symbols"].items()if symbol["info"]==18 and symbol["section"]==text["index"]}
    assert set(exports)==set(EXPORTS)
    spans=[]
    for symbol in exports.values():
        lo,hi=symbol["value"],symbol["value"]+symbol["size"]
        assert 0<=lo<hi<=text["size"];spans.append((lo,hi))
    spans.sort();assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    assert not {name:v for name,v in parsed["symbols"].items()if name and v["section"]==0}
    assert all(not s["size"]for s in parsed["sections"].values()if s["type"]in (4,9))
    records=abi_records(Path(row["path"]));assert records==row["abi"]
    assert [[v["name"],v["kind"],v["parameters"],v["result"],v["effects"],v["register_words"],v["calls"],v["contract"]]for v in records]==RECORDS
    meta=parsed["sections"][".hia.abi"]
    assert (meta["type"],meta["flags"],meta["alignment"],meta["size"])==(1,0,8,METADATA_BYTES)
    assert meta["data"][:8]==b"HIALVW01"
    assert struct.unpack_from("<3Q",meta["data"],8)==(1,3,320)
    return raw,parsed,exports,records

def text_binding(row,library):
    raw,parsed,exports,records=inspect_object(row)
    linked_raw=Path(library).read_bytes();linked=elf(linked_raw)
    original=parsed["sections"][".text"];text=linked["sections"][".text"]
    bases={linked["symbols"][name]["value"]-symbol["value"]for name,symbol in exports.items()}
    assert len(bases)==1;base=bases.pop();offset=base-text["address"]
    assert 0<=offset and offset+original["size"]<=text["size"]
    assert text["data"][offset:offset+original["size"]]==original["data"]
    for name,symbol in exports.items():
        final=linked["symbols"][name]
        assert final["info"]==18 and final["size"]==symbol["size"]
    assert linked["sections"][".hia.abi"]["data"]==parsed["sections"][".hia.abi"]["data"]
    meta=linked["sections"][".hia.abi"]
    assert (meta["type"],meta["flags"],meta["alignment"],meta["size"])==(1,0,8,METADATA_BYTES)
    assert ".rela.dyn"not in linked["sections"]and ".rela.plt"not in linked["sections"]
    return dict(object_sha256=sha(raw),shared_sha256=sha(linked_raw),text_base=base,text_bytes=original["size"],
                text_sha256=sha(original["data"]),complete_text_unchanged=True,relocations=[],
                exports={name:dict(address=linked["symbols"][name]["value"],object_offset=symbol["value"],bytes=symbol["size"])for name,symbol in exports.items()},
                abi_records=records,metadata=dict(bytes=METADATA_BYTES,sha256=sha(meta["data"]),alignment=8),
                ordinary_contract=1,all_three_exports_bound=True)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed["sections"][".text"];symbols={name:row["value"]for name,row in parsed["symbols"].items()}
    decoder=Path(shutil.which("objdump")or "").resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
    instructions=stack.decode(section["data"],section["address"],decoder);measured={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section["address"],section["address"]+section["size"])],symbols,-1,65536)
        assert hasattr(analyzer,"arithmetic_trap_sites"),"Reviewed exact-arithmetic stack analyzer required"
        bound=analyzer.function(symbols[name]);assert bound["return_sites"]>0 and not analyzer.handoff_sites
        complete=bound["bytes"]+8;required=3*complete+4096;assert required<=65536
        measured[name]=dict(export_stack_bytes=bound["bytes"],with_one_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound["chain"],
            explicit_trap_sites=sorted(analyzer.trap_sites),possible_divide_exception_sites=sorted(analyzer.arithmetic_trap_sites))
    worst=max(EXPORTS,key=lambda name:measured[name]["required_stack_bytes"])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
                exports=measured,maximum_export=worst,required_stack_bytes=measured[worst]["required_stack_bytes"],
                fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
                complete_export_graphs_analyzed=True,standalone_only=True,divide_exception_freedom_proved=False,
                actual_syscall_stack_proved=False,full_runtime_stack_proof_required=True)

def compile_source(output,compiler,source):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    assert type(source)is bytes
    return linking.strict.compile_twice(Path(compiler).resolve(),output,"task-rusage-values",source)

def scope():
    return dict(subject_entry_calls=0,real_task_accounting_sampled=False,actual_getrusage_calls=0,
                actual_wait4_calls=0,user_memory_access=False,fault_behavior_qualified=False,
                host_runtime_qualified=False,syscall_complete=False,full_linux_acceptance="HOLD")

def artifact_files(output):
    output=Path(output)
    return {str(path.relative_to(output)):identity(path)for path in sorted(output.rglob("*"))
            if path.is_file()and path!=output/"report.json"and not path.is_relative_to(output/"inputs")}

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status="FAIL",output=str(output),
                completed_component_source_pairs=0,completed_component_compiles=0,
                compiler_invocation_total=None,
                unfinished_compile_attempts="Original attempt files are retained; completed-pair counts are not total attempts",
                **scope())
    try:
        binding=source_binding();inputs=save_inputs(output);source_check=verify_inputs(output,inputs)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        qualification=disjoint.validate_compiler(directory);tools=tools_binding()
        result.update(binding=binding,source_inputs=inputs,source_check=source_check,tools=tools,
                      compilers=dict(core=identity(core),disjoint=identity(directory/"compiler-rebuilt-2")),
                      compiler_qualification=qualification)
        objects=output/"objects";objects.mkdir()
        subject=compile_source(objects,directory/"compiler-rebuilt-2",SOURCE.read_bytes())
        result.update(completed_component_source_pairs=1,completed_component_compiles=2)
        inspect_object(subject);result["subject"]=subject
        admission=output/"admission";admission.mkdir()
        graph=linking.admit_and_link(core,admission,[Path(subject["path"])],exported=EXPORTS[1],
                                    expected_object_sha256=[subject["object_sha256"]])
        result.update(status="COMPILED",graph=dict(object_paths=[subject["path"]],object_sha256=[subject["object_sha256"]],**graph),
                      object_count=1,record_count=3,external_relocations=0,export_count=3,metadata_bytes=METADATA_BYTES,
                      shared_library=identity(graph["linked"]["path"]),
                      compile_files={p.name:identity(p)for p in sorted(objects.iterdir())if p.is_file()},
                      gate_files={name:identity(admission/name)for name in ("bundle.bin","gate-output.bin","gate-workspace.bin")},
                      native_text_binding=text_binding(subject,graph["linked"]["path"]),
                      stack=measure_stack(graph["linked"]["path"]),native_admission_gate_executed=True,
                      tool_compile_receipts=dict(prelink_gate=graph["prelink"]["native_gate"]),
                      all_artifacts=artifact_files(output))
        verify(result)
    except BaseException as error:
        result.update(status="FAIL",error=repr(error))
        try:write_json(output/"report.json",result)
        except BaseException as save_error:
            if hasattr(error,"add_note"):error.add_note("Failure report save failed: "+repr(save_error))
        raise
    write_json(output/"report.json",result);return result

def verify(result):
    assert result["schema"]==SCHEMA and result["status"]=="COMPILED"
    assert result["binding"]==source_binding()
    assert result["source_check"]==verify_inputs(result["output"],result["source_inputs"])
    assert result["tools"]==tools_binding()
    assert set(result["compilers"])=={"core","disjoint"}
    for row in result["compilers"].values():assert identity(row["path"])==row
    assert result["compilers"]["core"]["sha256"]==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
    assert result["compiler_qualification"]==disjoint.validate_compiler(Path(result["compilers"]["disjoint"]["path"]).parent)
    output=Path(result["output"]);assert output==output.resolve()
    subject=result["subject"];path=Path(subject["path"])
    assert path==output/"objects/task-rusage-values.o"
    raw=path.read_bytes();inspect_object(subject)
    assert subject["source_sha256"]==sha(SOURCE.read_bytes())and path.with_suffix(".hepta").read_bytes()==SOURCE.read_bytes()
    assert subject["compiler_sha256"]==result["compilers"]["disjoint"]["sha256"]and subject["empty_PATH_identical_compiles"]==2
    for index in range(2):
        assert path.with_name(path.stem+f".compile-{index}.stdout").read_bytes()==raw
        assert path.with_name(path.stem+f".compile-{index}.stderr").read_bytes()==b""
    assert path.parent==(Path(result["output"])/"objects").resolve()
    expected_names={"task-rusage-values.hepta","task-rusage-values.o"}
    expected_names.update(f"task-rusage-values.compile-{index}.{suffix}"for index in range(2)for suffix in ("stdout","stderr"))
    assert set(result["compile_files"])=={p.name for p in path.parent.iterdir()if p.is_file()}==expected_names
    for name,row in result["compile_files"].items():assert identity(path.parent/name)==row
    graph=result["graph"];gate=graph["prelink"]
    assert graph["object_paths"]==[subject["path"]]and graph["object_sha256"]==[subject["object_sha256"]]
    assert (gate["objects"],gate["records"],gate["relocations"],gate["object_capacity"],gate["code"])==(1,3,0,24,0)
    assert gate["profile"]=="heptakernel.hia-view-prelink24.v1"and gate["admitted_object_sha256"]==graph["object_sha256"]
    assert gate["order"]==[0]and gate["selected_by_object_count"]is True
    assert gate["immutable_link_inputs"]is gate["complete_readonly_input_unchanged"]is True
    assert gate["linux_memfd_seals"]==15 and gate["output_bytes"]==256
    assert set(result["gate_files"])=={"bundle.bin","gate-output.bin","gate-workspace.bin"}
    for name,field in (("bundle.bin","input_sha256"),("gate-output.bin","output_sha256"),("gate-workspace.bin","workspace_sha256")):
        row=result["gate_files"][name]
        assert identity(output/"admission"/name)==row and row["sha256"]==gate[field]
    answer=Path(result["gate_files"]["gate-output.bin"]["path"]).read_bytes()
    assert answer[:8]==b"HIALVO01"and struct.unpack_from("<3Q",answer,8)==(1,3,0)
    assert struct.unpack_from("<Q",answer,32)==(0,)and answer[40:]==bytes(216)
    assert (output/"admission/bundle.bin").read_bytes()==linking.bundle([raw])
    gate_lock_path=ROOT/"compatibility/hia-view-prelink24-lock.json"
    gate_lock=json.loads(gate_lock_path.read_bytes());tool=gate["native_gate"]
    gate_object=(output/"admission/gate.o").read_bytes()
    gate_text=elf(gate_object)["sections"][".text"]["data"]
    assert (output/"admission/gate.stdout").read_bytes()==gate_object
    assert (output/"admission/gate.stderr").read_bytes()==b""
    assert (output/"admission/gate.hepta").read_bytes()==(ROOT/gate_lock["source"]).read_bytes()
    assert tool["compiler_sha256"]==gate_lock["compiler_sha256"]==result["compilers"]["core"]["sha256"]
    assert tool["source_sha256"]==gate_lock["source_sha256"]==sha((output/"admission/gate.hepta").read_bytes())
    assert tool["object_sha256"]==gate_lock["object_sha256"]==sha(gate_object)
    assert tool["loaded_complete_text_sha256"]==gate_lock["text_sha256"]==sha(gate_text)
    assert elf((output/"admission/gate.so").read_bytes())["sections"][".text"]["data"]==gate_text
    assert tool["loaded_complete_text_unchanged"]is tool["original_16_object_gate_and_locks_unchanged"]is True
    assert tool["undefined_symbols"]==[]and tool["lock_sha256"]==sha(gate_lock_path.read_bytes())
    assert tool["profile"]==gate_lock["profile"]==gate["profile"]
    assert (tool["object_capacity"],tool["abi_record_capacity"],tool["output_bytes"],tool["workspace_bytes"])==(24,1024,256,65536)
    assert len((output/"admission/gate-workspace.bin").read_bytes())==65536
    linked=graph["linked"]
    assert Path(linked["path"])==output/"admission/linked"/(EXPORTS[1]+".so")
    assert linked["admitted_objects_match_linked_objects"]is linked["complete_loaded_text_unchanged"]is True
    assert linked["ctypes_result_bits"]==64 and linked["undefined_symbols"]==[]and linked["native_observations"]==[]
    assert result["shared_library"]==identity(linked["path"])and result["shared_library"]["sha256"]==linked["shared_sha256"]
    assert result["native_text_binding"]==text_binding(subject,linked["path"])
    assert result["stack"]==measure_stack(linked["path"])
    assert (result["object_count"],result["record_count"],result["external_relocations"],result["export_count"],result["metadata_bytes"])==(1,3,0,3,992)
    assert result["native_admission_gate_executed"]is True
    assert (result["completed_component_source_pairs"],result["completed_component_compiles"])==(1,2)
    assert result["compiler_invocation_total"]is None
    assert result["tool_compile_receipts"]==dict(prelink_gate=gate["native_gate"])
    assert result["all_artifacts"]==artifact_files(output)
    for key,value in scope().items():assert result[key]==value
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler",type=Path);parser.add_argument("--disjoint-compiler-dir",type=Path)
    parser.add_argument("--output",type=Path);parser.add_argument("--verify-only",type=Path)
    args=parser.parse_args()
    if args.verify_only:
        assert args.output is None and args.core_compiler is None and args.disjoint_compiler_dir is None
        original_identity=identity(args.verify_only);original=args.verify_only.read_bytes()
        result=verify(json.loads(original))
        assert args.verify_only.read_bytes()==original and identity(args.verify_only)==original_identity
    else:
        assert args.output and args.core_compiler and args.disjoint_compiler_dir
        result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result["status"],objects=1,records=3,exports=3,relocations=0,metadata_bytes=992,
                         required_stack_bytes=result["stack"]["required_stack_bytes"],host_runtime_qualified=False),sort_keys=True))
if __name__=="__main__":main()
