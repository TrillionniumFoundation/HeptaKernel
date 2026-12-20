#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build/recheck the isolated ordinary-buffer Adjusted resource snapshot object."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,shutil,struct,sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Adjusted resource snapshot qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import check_stack_unsigned_core_arithmetic as stack
from collections import Counter
import task_cputime_values_build_support as cpu
import task_rusage_values_build_support as usage
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records

SOURCE=ROOT/"src/task_rusage_adjusted_snapshot.hepta"
ABI=ROOT/"compatibility/task-rusage-adjusted-snapshot-abi.json"
AUTHOR=ROOT/"tools/author_task_rusage_adjusted_snapshot.py"
DOC=ROOT/"docs/native-task-rusage-adjusted-snapshot.md"
ORACLE=ROOT/"tests/task_rusage_adjusted_snapshot_oracle.py"
HOST=ROOT/"tests/test_task_rusage_adjusted_snapshot.py"
HOST_DOC=ROOT/"docs/native-task-rusage-adjusted-snapshot-host.md"
MAKE=ROOT/"tools/task_rusage_adjusted_snapshot.mk"
EXPORT="native_task_rusage_adjusted_snapshot"
IMPORTS=("native_task_cputime_adjust_values","native_task_rusage_normalize_sample","native_task_rusage_snapshot")
EXPORTS=(EXPORT,)+cpu.EXPORTS+usage.EXPORTS
FUNCTIONS=(EXPORT,"rac_copy")
ROLES=("caller","cputime","rusage")
RECORDS=[[EXPORT,2,[6,6,7],1,14,6,0,1],
         [IMPORTS[0],1,[6,7,7],1,14,6,1,1],
         [IMPORTS[1],1,[6,7],1,14,4,1,1],
         [IMPORTS[2],1,[6,7],1,14,4,1,1]]
METADATA_BYTES=1312
LINKED_METADATA_BYTES=2656
SCHEMA="heptakernel.task-rusage-adjusted-snapshot-native.v1"
PINS={'src/task_rusage_adjusted_snapshot.hepta': '32da057b7c7595e78fbc59ec59289b838f89da60470d1313a76b49fa77c60961', 'compatibility/task-rusage-adjusted-snapshot-abi.json': 'c3e7551f0a576b5826ed2a96a1417a3e417e7716589d20905969e9ca5291710a', 'tools/author_task_rusage_adjusted_snapshot.py': 'cce7eebd1bf38a4e5f8bf9ddbb217145b62b3385de14c61d156a8fd02f4fce73', 'docs/native-task-rusage-adjusted-snapshot.md': '76a284088ec98af93076e57b0160f96580c3aa7d4f0fef32079a894d8ec47eed', 'tests/task_rusage_adjusted_snapshot_oracle.py': '54b3aedbcb758b712ee6794fef9e98dfdbc6e7655eed3b1b19c3a14f8f6147d4', 'tools/check_stack_unsigned_core_arithmetic.py': 'a970feef82e987e6609af29762c49e18b08ceae23c2cbbdcfa4427b3f16d6af5'}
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
    paths={SOURCE,ABI,AUTHOR,DOC,ORACLE,HOST,HOST_DOC,MAKE,Path(__file__).resolve(),
           ROOT/"Makefile",ROOT/".github/workflows/native-task-accounting-values.yml"}
    paths.update(cpu.source_paths())
    paths.update(usage.source_paths())
    paths.update(disjoint.input_paths())
    paths.update(linking.prelink_input_paths())
    paths.update(stack.source_paths())
    paths.update(ROOT/name for name in PINS)
    pending=[path for path in paths if path.suffix==".py"]
    seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        seen.add(path)
        assert path.is_relative_to(ROOT)and path.is_file()and not path.is_symlink()
        raw=path.read_bytes();tree=ast.parse(raw,filename=str(path))
        names=set()
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):
                names.update(alias.name.split(".")[0]for alias in node.names)
            elif isinstance(node,ast.ImportFrom)and node.level==0 and node.module:
                names.add(node.module.split(".")[0])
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
    assert re.findall(rb"^exports\(([^\n]*)\)",raw,re.M)==[EXPORT.encode()]
    assert tuple(re.findall(rb"^import ([A-Za-z_][A-Za-z0-9_]*)",raw,re.M))==tuple(n.encode()for n in IMPORTS)
    calls=Counter(value.decode()for value in re.findall(rb'"function":"([^"\n]+)"',raw))
    assert calls==Counter({"rac_copy":5,**dict.fromkeys(IMPORTS,1)})
    assert contract["schema"]=="heptakernel.task-rusage-adjusted-snapshot-abi.v1"and contract["version"]==1
    assert contract["profile"]=="hepta.hia.program.disjoint.v1"
    assert contract["source"]=="src/task_rusage_adjusted_snapshot.hepta"
    assert contract["source_identity"]["sha256"]==sha(raw)
    assert contract["exports"]==[dict(name=EXPORT,parameters=["readbuf","readbuf","mutbuf"],
        root_bytes=[40,96,536],result="u64",effects=["read","write","trap"],sysv_argument_words=6)]
    assert [row["name"]for row in contract["imports"]]==list(IMPORTS)
    for row,module in zip(contract["imports"],(cpu,usage,usage),strict=True):
        assert row["source"]==str(module.SOURCE.relative_to(ROOT))
        assert row["source_identity"]["sha256"]==sha(module.SOURCE.read_bytes())
    semantics=contract["semantics"]
    assert semantics["provider_order"]==list(IMPORTS)
    assert semantics["public_copy_order"]==["staged_rusage -> public_rusage","staged_previous -> public_previous"]
    assert semantics["all_loans_ended_before_status_branch"]is semantics["normal_nonzero_preserves_public_prefix"]is True
    assert semantics["shape_refusal_preserves_entire_work"]is semantics["public_writes_only_after_all_three_zero"]is True
    assert contract["work"]["bytes"]==536 and contract["work"]["public_bytes"]==168
    assert [(row["offset"],row["bytes"])for row in contract["work"]["regions"]]==[
        (0,144),(144,24),(168,24),(192,16),(208,96),(304,88),(392,144)]
    assert contract["status"]["success"]==0 and contract["status"]["invalid_shape_u64"]==(1<<64)-22
    assert contract["status"]["provider_status_propagated_full_u64"]is True
    assert contract["qualification"]["syscall_complete"]is contract["qualification"]["native_executed"]is False
    policy=stack.load_policy();assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
    return dict(pinned_sources=pinned,contract=contract,metadata_bytes=METADATA_BYTES,
        expected_records=RECORDS,stack_policy=identity(stack.POLICY),
        providers=dict(cputime=cpu.source_binding(),rusage=usage.source_binding()),
        source_call_sites=dict(calls),source_call_site_count=sum(calls.values()),
        scope="Supplied coherent CPU/resource values only; no scheduler, task lock, or syscall qualification")

def save_inputs(output):
    output=Path(output)
    rows={str(path.relative_to(ROOT)):identity(path)for path in source_paths()}
    for name,row in rows.items():
        raw=(ROOT/name).read_bytes();assert len(raw)==row["bytes"]and sha(raw)==row["sha256"]
        path=output/"inputs"/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    return rows

def verify_inputs(output,rows):
    assert set(rows)=={str(path.relative_to(ROOT))for path in source_paths()}
    reparse={str(Path(__file__).resolve().relative_to(ROOT)),str(HOST.relative_to(ROOT))}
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

def inspect_caller(row):
    raw=Path(row["path"]).read_bytes();assert sha(raw)==row["object_sha256"]
    assert raw[:6]==b"\x7fELF\x02\x01"and struct.unpack_from("<HHI",raw,16)==(1,62,1)
    parsed=elf(raw);text=parsed["sections"][".text"]
    assert (text["size"],sha(text["data"]))==(row["text_bytes"],row["text_sha256"])
    exports={name:symbol for name,symbol in parsed["symbols"].items()if symbol["info"]==18 and symbol["section"]==text["index"]}
    assert set(exports)=={EXPORT};symbol=exports[EXPORT]
    assert 0<=symbol["value"]<symbol["value"]+symbol["size"]<=text["size"]
    undefined={name:value for name,value in parsed["symbols"].items()if name and value["section"]==0}
    assert set(undefined)==set(IMPORTS)and all(value["info"]==18 for value in undefined.values())
    records=abi_records(Path(row["path"]));assert records==row["abi"]
    assert [[v["name"],v["kind"],v["parameters"],v["result"],v["effects"],v["register_words"],v["calls"],v["contract"]]for v in records]==RECORDS
    meta=parsed["sections"][".hia.abi"]
    assert (meta["type"],meta["flags"],meta["alignment"],meta["size"])==(1,0,8,METADATA_BYTES)
    assert meta["data"][:8]==b"HIALVW01"and struct.unpack_from("<3Q",meta["data"],8)==(1,4,320)
    reloc=parsed["sections"][".rela.text"];assert reloc["size"]==72
    assert all(not value["size"]or name==".rela.text"for name,value in parsed["sections"].items()if value["type"]in (4,9))
    targets=[];offsets=[]
    for at in range(0,reloc["size"],24):
        offset,info,addend=struct.unpack_from("<QQq",reloc["data"],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=text["size"]
        assert text["data"][offset-1]==0xe8 and text["data"][offset:offset+4]==bytes(4)
        target=parsed["records"][info>>32]
        assert target["name"]in IMPORTS and target["section"]==0 and target["info"]==18
        targets.append(target["name"]);offsets.append(offset)
    assert Counter(targets)==Counter(IMPORTS)and len(set(offsets))==3
    assert all(a+4<=b for a,b in zip(sorted(offsets),sorted(offsets)[1:]))
    return raw,parsed,exports,records

def inspect_rows(rows):
    assert set(rows)==set(ROLES)
    return dict(caller=inspect_caller(rows["caller"]),cputime=cpu.inspect_object(rows["cputime"]),
                rusage=usage.inspect_object(rows["rusage"]))

def text_binding(rows,library):
    """Preserve all three object texts except the three declared call rel32 slots."""
    inspected=inspect_rows(rows);linked_raw=Path(library).read_bytes();final=elf(linked_raw)
    whole=final["sections"][".text"];results={};intervals=[];metadata=[];all_exports=set()
    for role in ROLES:
        raw,parsed,exports,records=inspected[role];section=parsed["sections"][".text"]
        bases={final["symbols"][name]["value"]-symbol["value"]for name,symbol in exports.items()}
        assert len(bases)==1;base=bases.pop();offset=base-whole["address"]
        assert 0<=offset and offset+section["size"]<=whole["size"]
        expected=bytearray(section["data"]);calls=[]
        reloc=parsed["sections"].get(".rela.text",dict(size=0,data=b""));allowed=IMPORTS if role=="caller"else ()
        assert reloc["size"]==24*len(allowed)
        for at in range(0,reloc["size"],24):
            slot,info,addend=struct.unpack_from("<QQq",reloc["data"],at)
            assert info&0xffffffff==4 and addend==-4 and expected[slot-1]==0xe8
            assert expected[slot:slot+4]==bytes(4)
            target=parsed["records"][info>>32]["name"];assert target in allowed
            destination=final["symbols"][target]["value"];delta=destination+addend-base-slot
            assert -(1<<31)<=delta<(1<<31);struct.pack_into("<i",expected,slot,delta)
            calls.append(dict(offset=slot,target=target,address=destination,displacement=delta))
        assert Counter(row["target"]for row in calls)==Counter(allowed)
        assert whole["data"][offset:offset+len(expected)]==expected
        assert not all_exports.intersection(exports);all_exports.update(exports)
        for name,symbol in exports.items():
            final_symbol=final["symbols"][name]
            assert final_symbol["info"]==18 and final_symbol["size"]==symbol["size"]
        intervals.append((base,base+len(expected)));metadata.append(parsed["sections"][".hia.abi"]["data"])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section["data"]),loaded_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final["symbols"][name]["value"],object_offset=symbol["value"],bytes=symbol["size"])for name,symbol in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0]for a,b in zip(intervals,intervals[1:]))
    assert all_exports==set(EXPORTS)and len(all_exports)==5
    assert {name for name,row in final["symbols"].items()if row["info"]==18 and row["section"]==whole["index"]}==set(EXPORTS)
    meta=final["sections"][".hia.abi"]
    assert (meta["type"],meta["flags"],meta["alignment"],meta["size"])==(1,0,8,LINKED_METADATA_BYTES)
    assert meta["data"]==b"".join(metadata)
    assert [len(inspected[role][3])for role in ROLES]==[4,1,3]
    assert sum(len(row["relocations"])for row in results.values())==3
    assert not {name:row for name,row in final["symbols"].items()if name and row["section"]==0}
    assert ".rela.dyn"not in final["sections"]and ".rela.plt"not in final["sections"]
    return dict(objects=results,shared_sha256=sha(linked_raw),nonoverlapping_complete_texts=True,
        complete_provider_texts_preserved=True,all_five_exports_bound=True,only_three_declared_rel32_changed=True,
        linked_complete_text=dict(address=whole["address"],bytes=whole["size"],sha256=sha(whole["data"])),
        metadata=dict(bytes=LINKED_METADATA_BYTES,sha256=sha(meta["data"]),alignment=8,
            explicit_link_order=list(ROLES),record_counts=[4,1,3],complete_original_sections_concatenated=True,
            extra_padding_bytes=0),ordinary_contract=1)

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
    return linking.strict.compile_twice(Path(compiler).resolve(),output,"task-rusage-adjusted-snapshot",source)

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
    result=dict(schema=SCHEMA,status="FAIL",output=str(output),provider_reports={},
        completed_component_source_pairs=0,completed_component_compiles=0,compiler_invocation_total=None,
        unfinished_compile_attempts="Completed pairs are not total attempts; every original attempt file is retained",**scope())
    try:
        binding=source_binding();inputs=save_inputs(output);source_check=verify_inputs(output,inputs)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        qualification=disjoint.validate_compiler(directory);tools=tools_binding()
        compilers=dict(core=identity(core),disjoint=identity(directory/"compiler-rebuilt-2"))
        result.update(binding=binding,source_inputs=inputs,source_check=source_check,tools=tools,
                      compilers=compilers,compiler_qualification=qualification)
        write_json(output/"report.json",result);providers={}
        for role,module in (("cputime",cpu),("rusage",usage)):
            provider=module.build(output/"fresh-providers"/role,core_compiler=core,disjoint_compiler_dir=directory)
            module.verify(provider);assert provider["compilers"]==compilers
            assert provider["binding"]==binding["providers"][role]
            report=output/"fresh-providers"/role/"report.json";assert json.loads(report.read_bytes())==provider
            result["provider_reports"][role]=identity(report);providers[role]=provider
            result["completed_component_source_pairs"]+=1;result["completed_component_compiles"]+=2
            write_json(output/"report.json",result)
        objects=output/"objects";objects.mkdir()
        caller=compile_source(objects,directory/"compiler-rebuilt-2",SOURCE.read_bytes());inspect_caller(caller)
        result["completed_component_source_pairs"]+=1;result["completed_component_compiles"]+=2
        rows=dict(caller=caller,cputime=providers["cputime"]["subject"],rusage=providers["rusage"]["subject"])
        inspect_rows(rows);result["objects"]=rows;write_json(output/"report.json",result)
        admission=output/"admission";admission.mkdir()
        paths=[Path(rows[role]["path"])for role in ROLES];hashes=[rows[role]["object_sha256"]for role in ROLES]
        graph=linking.admit_and_link(core,admission,paths,exported=EXPORT,expected_object_sha256=hashes)
        result.update(status="COMPILED",graph=dict(object_paths=list(map(str,paths)),object_sha256=hashes,**graph),
            object_count=3,record_count=8,external_relocations=3,export_count=5,metadata_bytes=LINKED_METADATA_BYTES,
            shared_library=identity(graph["linked"]["path"]),compile_files={p.name:identity(p)for p in sorted(objects.iterdir())if p.is_file()},
            gate_files={name:identity(admission/name)for name in ("bundle.bin","gate-output.bin","gate-workspace.bin")},
            native_text_binding=text_binding(rows,graph["linked"]["path"]),stack=measure_stack(graph["linked"]["path"]),
            native_admission_gate_executed=True,tool_compile_receipts=dict(prelink_gate=graph["prelink"]["native_gate"]),
            fresh_provider_compilation=True,old_report_rebased=False,all_artifacts=artifact_files(output))
        verify(result)
    except BaseException as error:
        result.update(status="FAIL",error=repr(error))
        try:write_json(output/"report.json",result)
        except BaseException as save_error:
            if hasattr(error,"add_note"):error.add_note("Failure report save failed: "+repr(save_error))
        raise
    write_json(output/"report.json",result);return result

def verify_provider_reports(result):
    output=Path(result["output"]);assert set(result["provider_reports"])=={"cputime","rusage"}
    reports={}
    for role,module in (("cputime",cpu),("rusage",usage)):
        path=output/"fresh-providers"/role/"report.json";record=result["provider_reports"][role]
        assert identity(path)==record;raw=path.read_bytes();provider=json.loads(raw)
        module.verify(provider);assert path.read_bytes()==raw and identity(path)==record
        assert provider["compilers"]==result["compilers"]and provider["binding"]==result["binding"]["providers"][role]
        assert provider["subject_entry_calls"]==0 and Path(provider["output"])==path.parent
        assert result["objects"][role]==provider["subject"];reports[role]=provider
    return reports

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
    verify_provider_reports(result);rows=result["objects"];inspect_rows(rows)
    sources=dict(caller=SOURCE,cputime=cpu.SOURCE,rusage=usage.SOURCE)
    for role in ROLES:
        row=rows[role];path=Path(row["path"]);raw=path.read_bytes()
        assert path.is_relative_to(output)and row["source_sha256"]==sha(sources[role].read_bytes())
        assert path.with_suffix(".hepta").read_bytes()==sources[role].read_bytes()
        assert row["compiler_sha256"]==result["compilers"]["disjoint"]["sha256"]and row["empty_PATH_identical_compiles"]==2
        for index in range(2):
            assert path.with_name(path.stem+f".compile-{index}.stdout").read_bytes()==raw
            assert path.with_name(path.stem+f".compile-{index}.stderr").read_bytes()==b""
    caller=rows["caller"];path=Path(caller["path"])
    assert path==output/"objects/task-rusage-adjusted-snapshot.o"
    expected_names={"task-rusage-adjusted-snapshot.hepta","task-rusage-adjusted-snapshot.o"}
    expected_names.update(f"task-rusage-adjusted-snapshot.compile-{index}.{suffix}"for index in range(2)for suffix in ("stdout","stderr"))
    assert set(result["compile_files"])=={p.name for p in path.parent.iterdir()if p.is_file()}==expected_names
    for name,row in result["compile_files"].items():assert identity(path.parent/name)==row
    graph=result["graph"];gate=graph["prelink"]
    assert graph["object_paths"]==[rows[role]["path"]for role in ROLES]
    assert graph["object_sha256"]==[rows[role]["object_sha256"]for role in ROLES]
    assert (gate["objects"],gate["records"],gate["relocations"],gate["object_capacity"],gate["code"])==(3,8,3,24,0)
    assert gate["profile"]=="heptakernel.hia-view-prelink24.v1"and gate["admitted_object_sha256"]==graph["object_sha256"]
    assert set(gate["order"])=={0,1,2}and len(gate["order"])==3
    assert gate["order"].index(0)>max(gate["order"].index(1),gate["order"].index(2))
    assert gate["selected_by_object_count"]is True
    assert gate["immutable_link_inputs"]is gate["complete_readonly_input_unchanged"]is True
    assert gate["linux_memfd_seals"]==15 and gate["output_bytes"]==256
    assert set(result["gate_files"])=={"bundle.bin","gate-output.bin","gate-workspace.bin"}
    for name,field in (("bundle.bin","input_sha256"),("gate-output.bin","output_sha256"),("gate-workspace.bin","workspace_sha256")):
        row=result["gate_files"][name]
        assert identity(output/"admission"/name)==row and row["sha256"]==gate[field]
    answer=(output/"admission/gate-output.bin").read_bytes()
    assert answer[:8]==b"HIALVO01"and struct.unpack_from("<3Q",answer,8)==(3,8,3)
    assert list(struct.unpack_from("<3Q",answer,32))==gate["order"]and answer[56:]==bytes(200)
    assert (output/"admission/bundle.bin").read_bytes()==linking.bundle([Path(rows[role]["path"]).read_bytes()for role in ROLES])
    gate_lock_path=ROOT/"compatibility/hia-view-prelink24-lock.json"
    gate_lock=json.loads(gate_lock_path.read_bytes());tool=gate["native_gate"]
    gate_object=(output/"admission/gate.o").read_bytes();gate_text=elf(gate_object)["sections"][".text"]["data"]
    assert (output/"admission/gate.stdout").read_bytes()==gate_object and (output/"admission/gate.stderr").read_bytes()==b""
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
    linked=graph["linked"];assert Path(linked["path"])==output/"admission/linked"/(EXPORT+".so")
    assert linked["admitted_objects_match_linked_objects"]is linked["complete_loaded_text_unchanged"]is True
    assert linked["ctypes_result_bits"]==64 and linked["undefined_symbols"]==[]and linked["native_observations"]==[]
    assert result["shared_library"]==identity(linked["path"])and result["shared_library"]["sha256"]==linked["shared_sha256"]
    assert result["native_text_binding"]==text_binding(rows,linked["path"])
    assert result["stack"]==measure_stack(linked["path"])and set(result["stack"]["exports"])==set(EXPORTS)
    assert (result["object_count"],result["record_count"],result["external_relocations"],result["export_count"],result["metadata_bytes"])==(3,8,3,5,2656)
    assert result["native_admission_gate_executed"]is result["fresh_provider_compilation"]is True
    assert result["old_report_rebased"]is False
    assert (result["completed_component_source_pairs"],result["completed_component_compiles"])==(3,6)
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
    print(json.dumps(dict(status=result["status"],objects=3,records=8,exports=5,relocations=3,metadata_bytes=2656,
                         required_stack_bytes=result["stack"]["required_stack_bytes"],host_runtime_qualified=False),sort_keys=True))
if __name__=="__main__":main()
