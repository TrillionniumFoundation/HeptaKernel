#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the new object using exactly two pure original reader definitions."""
import ast,hashlib,json,pathlib,struct,sys
Path=pathlib.Path
BASE=Path("/tmp/HeptaKernel-current-mm-retire-apply-532aafcf-v2")
ORIGINAL=BASE/"source"
OUT=BASE/"abi-readback-01";OUT.mkdir()
def deny(event,args):
    if event in ("subprocess.Popen","os.system","os.posix_spawn","ctypes.dlopen","ctypes.dlsym") or event.startswith("socket."):
        raise RuntimeError("Readonly ABI reader forbids external execution: "+event)
    if event=="import" and args[0].split(".")[0] in {"ctypes","mmap"}:
        raise RuntimeError("Readonly ABI reader forbids native transport import")
sys.addaudithook(deny)
sha=lambda b:hashlib.sha256(b).hexdigest()
namespace={"Path":Path,"struct":struct};sources=[]
pins=[("tests/hia_link_scalar_support.py","elf","a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7"),
      ("tests/hia_link_views_support.py","abi_records","cc04bf8763a7c11aeaa4b9e7ef59e5c42d3ac9a066c28e1a0a2780afe2f7e455")]
for path,name,want in pins:
    raw=(ORIGINAL/path).read_bytes();assert sha(raw)==want
    dest=OUT/"inputs"/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
    text=raw.decode();nodes=[n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name==name]
    assert len(nodes)==1
    node=nodes[0]
    assert not any(isinstance(n,(ast.Import,ast.ImportFrom,ast.Global,ast.Nonlocal)) for n in ast.walk(node))
    assert not any(isinstance(n,ast.Name) and n.id in {"C","ctypes","mmap","subprocess","eval","exec","__import__"} for n in ast.walk(node))
    complete=ast.get_source_segment(text,node).encode()
    (OUT/(name+".py")).write_bytes(complete+b"\n")
    sources.append(dict(path=path,bytes=len(raw),sha256=want,selected_definition=name,
       selected_definition_sha256=sha(complete),complete_definition_preserved=True))
    executable=ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[]))
    exec(compile(executable,str(dest)+"#"+name,"exec"),namespace)

EXPORT="native_disk_init_exec_old_mm_retire_apply_v1"
VALIDATE="native_disk_init_exec_old_mm_retire_validate_v1"
PMM="native_disk_init_pmm_pages"
OWNER="native_disk_init_current_mm_ownership_v1"
PLANNER="native_disk_init_current_mm_usercopy_plan_v1"
IMPORTS=(VALIDATE,PMM,OWNER,PLANNER)
fields=("name","kind","parameters","result","effects","register_words","calls","contract")
expected=[[EXPORT,2,[6,6,7],1,14,6,0,1],[VALIDATE,1,[6,6,7],1,14,6,1,1],
 [PMM,1,[6,7,7],3,14,6,1,1],[OWNER,1,[6,6,6],1,10,6,1,1],[PLANNER,1,[6,6,7],1,14,6,1,1]]
def verify(path):
    raw=path.read_bytes()
    assert struct.unpack_from("<HH",raw,16)==(1,62),"not x86-64 relocatable object"
    obj=namespace["elf"](raw);records=namespace["abi_records"](path)
    assert {n for n in obj["sections"] if n.startswith(".hia.")}=={".hia.abi"},"ordinary-only metadata mismatch"
    assert [[r[k] for k in fields] for r in records]==expected,"exact ordinary ABI mismatch"
    metadata=obj["sections"][".hia.abi"]["data"]
    assert len(metadata)==32+5*320,"complete metadata extent mismatch"
    for i,row in enumerate(records):
        at=32+i*320;arity=len(row["parameters"]);name=row["name"].encode()
        assert metadata[at+40+8*arity:at+168]==bytes(128-8*arity),"nonzero unused ABI parameters"
        assert metadata[at+168+len(name):at+296]==bytes(128-len(name)),"nonzero ABI name padding"
        symbol=obj["records"][row["symbol"]]
        assert symbol["name"]==row["name"],"ABI symbol index mismatch"
    section=obj["sections"][".text"];text=section["data"]
    exports=sorted(n for n,r in obj["symbols"].items() if r["info"]==18 and r["section"]==section["index"])
    assert exports==[EXPORT],"unexpected ordinary export"
    undefined=sorted(n for n,r in obj["symbols"].items() if r["section"]==0 and r["info"]>>4==1)
    assert undefined==sorted(IMPORTS),"unexpected undefined imports"
    rel=obj["sections"][".rela.text"]["data"]
    assert len(rel)==96,"expected exactly four external calls"
    calls=[]
    for offset,info,addend in struct.iter_unpack("<QQq",rel):
        assert info&0xffffffff==4 and addend==-4 and 1<=offset<=len(text)-4 and text[offset-1]==0xe8 and text[offset:offset+4]==bytes(4),"rel32 opcode/type/addend mismatch"
        target=obj["records"][info>>32]["name"]
        assert target in IMPORTS,"unbound ordinary import"
        calls.append(dict(text_displacement_offset=offset,symbol=target,addend=addend,type=info&0xffffffff))
    assert sorted(r["symbol"] for r in calls)==sorted(IMPORTS)
    assert not any(name in sys.modules for name in ("ctypes","mmap")),"native transport module loaded"
    return dict(object_bytes=len(raw),object_sha256=sha(raw),records=records,ordinary_exports=exports,
       undefined_ordinary_imports=undefined,rel32=calls,text_bytes=len(text),text_sha256=sha(text),
       metadata_bytes=len(metadata),metadata_sha256=sha(metadata),complete_metadata_and_import_binding=True)

report={"status":"PENDING","original_pure_definitions":sources,"generated_subject_executions":0,"guest_executions":0,"hia_interpretations":0}
try:
    original=(BASE/"compile-01/compile-0.stdout").read_bytes()
    assert len(original)==34504 and sha(original)=="d268247326f3e139cb29ea7178a2b4ac600ef42c5c4139c0f546689829150866"
    positive=OUT/"retire-apply.o";positive.write_bytes(original)
    result=verify(positive);parsed=namespace["elf"](original)
    controls=[]
    for name in ("u32-export-instead-of-u64","pmm-u64-instead-of-u32","bad-rel32-addend","nonzero-rel32-placeholder"):
        data=bytearray(original)
        if name=="u32-export-instead-of-u64":
            at=parsed["sections"][".hia.abi"]["offset"]+32+24
            struct.pack_into("<Q",data,at,3);wanted="exact ordinary ABI mismatch"
        elif name=="pmm-u64-instead-of-u32":
            at=parsed["sections"][".hia.abi"]["offset"]+32+2*320+24
            struct.pack_into("<Q",data,at,1);wanted="exact ordinary ABI mismatch"
        elif name=="bad-rel32-addend":
            at=parsed["sections"][".rela.text"]["offset"]+16
            struct.pack_into("<q",data,at,-8);wanted="rel32 opcode/type/addend mismatch"
        else:
            displacement=struct.unpack_from("<Q",parsed["sections"][".rela.text"]["data"],0)[0]
            at=parsed["sections"][".text"]["offset"]+displacement
            data[at]=1;wanted="rel32 opcode/type/addend mismatch"
        path=OUT/(name+".o");path.write_bytes(data)
        error=None
        try:verify(path)
        except AssertionError as exc:error=str(exc)
        assert error==wanted,("reader control not detected",name,error)
        controls.append(dict(name=name,bytes=len(data),sha256=sha(data),detected=True,error=error))
    report.update(status="ORDINARY_OBJECT_ABI_PASS",positive=result,controls=controls,
        original_pure_definitions_only=True,foreign_transport_imported=False,
        source_sha256="8064e3efc1d668106598bea557636e28fc79c2b645195945a4a4805366041c6b",
        complete_graph_linked=False,complete_graph_stack="UNQUALIFIED",native_admission_qualified=False,
        runtime_qualified=False,default_runtime_adopted=False)
except BaseException as error:
    report.update(status="FAIL",error=repr(error))
    (OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    raise
(OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True),flush=True)
