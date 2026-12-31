#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile/admit the ordinary brk prepare graph using existing locked tools."""
from __future__ import annotations
import argparse,json,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_brk_prepare_v1 as author
import disk_init_brk_plan_build_support as prior
from hia_link_views_support import abi_records
sha,identity,elf=prior.sha,prior.identity,prior.elf
EXPORT=author.EXPORT
EXPORTS=(EXPORT,"native_disk_init_brk_data_rlimit_admit_v1","native_disk_init_brk_plan","native_disk_init_brk_finish","native_linux_check_data_rlimit")
ROLES=("prepare","admission","plan","scalar")
FILES=dict(zip(ROLES,("src/disk_init_brk_prepare_v1.hepta","src/disk_init_brk_data_rlimit_admission_v1.hepta","src/disk_init_brk_plan.hepta","src/linux_data_rlimit.hepta")))
RECORDS={
"prepare":{EXPORT:(2,[6,6,7],14,0),EXPORTS[1]:(1,[6,6,1],10,1),EXPORTS[2]:(1,[6,7,1],14,1)},
"admission":{EXPORTS[1]:(2,[6,6,1],10,0),EXPORTS[4]:(1,[1,1,1,1,1],0,1)},
"plan":{EXPORTS[2]:(2,[6,7,1],14,0),EXPORTS[3]:(2,[7,6,1],14,0)},
"scalar":{EXPORTS[4]:(2,[1,1,1,1,1],0,0)}}
CALLS={"prepare":[EXPORTS[1],EXPORTS[2]],"admission":[EXPORTS[4]],"plan":[],"scalar":[]}
SCHEMA="heptakernel.disk-init-brk-prepare-native.v1"
def variants(raw):
    edits={
      "minimum-refusal-as-private":('minimum_status:u64 = const() {"value":1}','minimum_status:u64 = const() {"value":3}'),
      "old-break-from-minimum":('old_break_at:usize = const() {"value":32}','old_break_at:usize = const() {"value":24}'),
      "planned-target-as-old-break":('call(output,header_old_break_at,old_break)','call(output,header_old_break_at,requested)')}
    out={}
    for key,(old,new) in edits.items():
        assert raw.count(old.encode())==1
        out[key]=raw.replace(old.encode(),new.encode(),1)
    return out
def compile_inputs(variant="correct"):
    source,abi=author.generated(ROOT)
    assert (ROOT/author.SOURCE).read_bytes()==source and (ROOT/author.ABI).read_bytes()==abi
    out={key:(ROOT/path).read_bytes() for key,path in FILES.items()}
    if variant!="correct":out["prepare"]=variants(source)[variant]
    old=b"hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf\n"
    new=b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
    assert out["scalar"].startswith(old)
    out["scalar"]=new+out["scalar"][len(old):]
    assert out["scalar"].split(b"\n",1)[1]==(ROOT/FILES["scalar"]).read_bytes().split(b"\n",1)[1]
    return out
def source_paths():
    paths=set(prior.source_paths())|{ROOT/p for p in FILES.values()}
    paths|={ROOT/p for p in (author.ABI,"tools/author_disk_init_brk_prepare_v1.py",
      "tests/disk_init_brk_prepare_v1_build_support.py","tests/disk_init_brk_prepare_v1_reference.py",
      "tests/test_disk_init_brk_prepare_v1.py","compatibility/native-disk-init-brk-data-rlimit-admission-v1-abi.json",
      "compatibility/linux-data-rlimit-abi.json","tests/disk_init_brk_data_rlimit_admission_v1_reference.py",
      "tests/disk_init_brk_data_rlimit_admission_v1_cases.json")}
    return sorted(paths)
def inspect(role,row,source):
    path=Path(row["path"]);raw=path.read_bytes();obj=elf(raw)
    assert sha(raw)==row["object_sha256"] and path.with_suffix(".hepta").read_bytes()==source
    assert raw[:7]==b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH",raw,16)==(1,62)
    records=abi_records(path);found={r["name"]:r for r in records}
    assert len(found)==len(records)==len(RECORDS[role]) and set(found)==set(RECORDS[role])
    for name,(kind,parameters,effects,calls) in RECORDS[role].items():
        r=found[name]
        assert (r["kind"],r["parameters"],r["result"],r["effects"],r["calls"],r["contract"])==(kind,parameters,1,effects,calls,1)
        assert r["register_words"]<=6
    text=obj["sections"][".text"]
    exports={n:r for n,r in obj["symbols"].items() if r["info"]==18 and r["section"]==text["index"]}
    assert set(exports)=={n for n,r in RECORDS[role].items() if r[0]==2}
    assert all(not r["size"] or n==".rela.text" for n,r in obj["sections"].items() if r["type"]in(4,9))
    assert obj["sections"].get(".rela.text",{"size":0})["size"]==24*len(CALLS[role])
    assert row["empty_PATH_identical_compiles"]==2
    return obj,exports,records
def executable_bytes(raw,address,size):
    """Resolve a complete range through actual ELF64 executable load headers."""
    assert len(raw)>=64 and raw[:7]==b"\x7fELF\x02\x01\x01"
    offset=struct.unpack_from("<Q",raw,32)[0]
    stride,count=struct.unpack_from("<HH",raw,54)
    assert stride==56 and count>0 and offset+stride*count<=len(raw)
    matches=[]
    for index in range(count):
        kind,flags,file_at,virtual,physical,file_size,memory_size,alignment=struct.unpack_from("<IIQQQQQQ",raw,offset+index*stride)
        if kind!=1 or flags!=5:continue
        assert file_size<=memory_size and file_at+file_size<=len(raw)
        if virtual<=address and address+size<=virtual+file_size:
            start=file_at+address-virtual;matches.append(raw[start:start+size])
    assert len(matches)==1 and len(matches[0])==size
    return matches[0]
def text_bindings(rows,sources,library):
    raw=Path(library).read_bytes();final=elf(raw);text=final["sections"][".text"];result={};intervals=[]
    for role in ROLES:
        obj,exports,records=inspect(role,rows[role],sources[role]);section=obj["sections"][".text"]
        bases={final["symbols"][n]["value"]-r["value"] for n,r in exports.items()}
        assert len(bases)==1;base=bases.pop();wanted=bytearray(section["data"]);calls=[]
        rela=obj["sections"].get(".rela.text",{"data":b""})["data"]
        for at in range(0,len(rela),24):
            offset,info,addend=struct.unpack_from("<QQq",rela,at)
            assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(wanted)
            assert wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4)
            target=obj["records"][info>>32]["name"];assert target in CALLS[role]
            destination=final["symbols"][target]["value"];delta=destination+addend-base-offset
            assert -(1<<31)<=delta<1<<31
            struct.pack_into("<i",wanted,offset,delta)
            calls.append({"offset":offset,"target":target,"destination":destination,"displacement":delta})
        assert [r["target"] for r in calls]==CALLS[role]
        pos=base-text["address"];assert 0<=pos and text["data"][pos:pos+len(wanted)]==wanted
        assert executable_bytes(raw,base,len(wanted))==wanted
        intervals.append((base,base+len(wanted)))
        result[role]={"object_sha256":rows[role]["object_sha256"],"text_base":base,"text_bytes":len(wanted),
          "original_text_sha256":sha(section["data"]),"loaded_text_sha256":sha(wanted),"relocations":calls,"abi_records":records}
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    return result
def measure_stack(library):
    before=identity(library);image=elf(Path(library).read_bytes());text=image["sections"][".text"]
    symbols={n:r["value"] for n,r in image["symbols"].items()}
    decoder=Path(shutil.which("objdump")).resolve();decoder_id=identity(decoder)
    instructions=prior.stack.decode(text["data"],text["address"],decoder)
    analyzer=prior.stack.Analyzer(instructions,[(text["address"],text["address"]+text["size"])],symbols,-1,65536)
    policy=prior.stack.load_policy();proof={}
    for name in EXPORTS:
        row=analyzer.function(symbols[name]);peak=row["bytes"]+8
        required=peak*policy["minimum_capacity_multiple"]+policy["additional_reserve_bytes"]
        assert required<=65536,(name,required)
        proof[name]={"function_bytes":row["bytes"],"entry_call_bytes":8,"required_bytes":required,
          "fixed_capacity":65536,"critical_chain":row["chain"]}
    assert identity(library)==before and identity(decoder)==decoder_id
    return {"exports":proof,"policy":identity(prior.stack.POLICY),"decoder":decoder_id,
      "maximum_required_bytes":max(r["required_bytes"] for r in proof.values()),"runtime_stack_qualified":False}

def build(output,*,core_compiler,disjoint_compiler_dir,variant="correct"):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result={"schema":SCHEMA,"status":"FAIL","variant":variant,"output":str(output),
      "backend_calls":0,"finish_calls":0,"syscall12_installed":False,"full_linux_acceptance":"HOLD"}
    try:
        sources=compile_inputs(variant);inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name,row in inputs.items():
            dest=output/"inputs"/name;dest.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row["sha256"];dest.write_bytes(raw)
        core=Path(core_compiler).resolve();dd=Path(disjoint_compiler_dir).resolve()
        lock=json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())
        assert sha(core.read_bytes())==lock["compiler_sha256"]
        qualification=prior.disjoint.validate_compiler(dd);compiler=dd/"compiler-rebuilt-2";rows={}
        for role in ROLES:
            rows[role]=prior.compile_source(output/"objects",compiler,sources[role],name="brk-"+role)
            inspect(role,rows[role],sources[role])
        paths=[Path(rows[role]["path"]) for role in ROLES]
        hashes=[rows[role]["object_sha256"] for role in ROLES]
        admission=output/"admission";admission.mkdir()
        graph=prior.unified.admit_and_link(core,admission,paths,exported=EXPORT,expected_object_sha256=hashes)
        gate=graph["prelink"]
        assert (gate["objects"],gate["records"],gate["relocations"],gate["code"])==(4,8,3,0)
        library=graph["linked"]["path"]
        result.update(status="COMPILED",source_inputs=inputs,objects=rows,compiler=identity(compiler),
          core=identity(core),compiler_qualification=qualification,graph=graph,shared_library=identity(library),
          native_text_bindings=text_bindings(rows,sources,library),stack=measure_stack(library),
          compile_input_adaptation={"source":FILES["scalar"],"original_sha256":sha((ROOT/FILES["scalar"]).read_bytes()),
            "compiled_sha256":sha(sources["scalar"]),"only_profile_header_changed":True,
            "all_instruction_and_function_bytes_unchanged":True},
          gate_files={n:identity(admission/n) for n in ("bundle.bin","gate-output.bin","gate-workspace.bin")},
          compile_files={p.name:identity(p) for p in sorted((output/"objects").iterdir()) if p.is_file()})
        verify(result)
    except BaseException as error:result.update(status="FAIL",error=repr(error));raise
    finally:(output/"report.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    return result
def verify(result):
    assert result["schema"]==SCHEMA and result["status"]=="COMPILED"
    sources=compile_inputs(result["variant"]);root=Path(result["output"])
    assert set(result["source_inputs"])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in result["source_inputs"].items():
        assert identity(ROOT/name)==row and sha((root/"inputs"/name).read_bytes())==row["sha256"]
    for row in (result["compiler"],result["core"],result["shared_library"]):assert identity(row["path"])==row
    assert result["core"]["sha256"]==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
    assert result["compiler_qualification"]==prior.disjoint.validate_compiler(Path(result["compiler"]["path"]).parent)
    for role in ROLES:
        inspect(role,result["objects"][role],sources[role])
        assert result["objects"][role]["source_sha256"]==sha(sources[role])
        assert result["objects"][role]["compiler_sha256"]==result["compiler"]["sha256"]
    assert result["native_text_bindings"]==text_bindings(result["objects"],sources,result["shared_library"]["path"])
    assert result["stack"]==measure_stack(result["shared_library"]["path"])
    gate=result["graph"]["prelink"]
    assert (gate["objects"],gate["records"],gate["relocations"],gate["object_capacity"],gate["code"])==(4,8,3,24,0)
    assert gate["admitted_object_sha256"]==[result["objects"][role]["object_sha256"] for role in ROLES]
    for name,field in (("bundle.bin","input_sha256"),("gate-output.bin","output_sha256"),("gate-workspace.bin","workspace_sha256")):
        row=result["gate_files"][name];assert identity(row["path"])==row and row["sha256"]==gate[field]
    for row in result["compile_files"].values():assert identity(row["path"])==row
    assert result["backend_calls"]==result["finish_calls"]==0 and result["syscall12_installed"]is False
    assert result["full_linux_acceptance"]=="HOLD"
    return result
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("core-compiler","disjoint-compiler-dir","output"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--variant",choices=("correct",*variants((ROOT/author.SOURCE).read_bytes())),default="correct")
    a=p.parse_args();r=build(a.output,core_compiler=a.core_compiler,disjoint_compiler_dir=a.disjoint_compiler_dir,variant=a.variant)
    print(json.dumps({"status":r["status"],"variant":r["variant"],"objects":4,"maximum_required_stack":r["stack"]["maximum_required_bytes"]}))
if __name__=="__main__":main()
