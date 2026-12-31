#!/usr/bin/env python3
"""Run only the original pinned stdin compiler; inspect outputs as inert bytes."""
from pathlib import Path
import ast,hashlib,json,os,shutil,struct,subprocess,sys
BASE=Path("/tmp/HeptaKernel-pending-owners-532aafcf-v1")
SOURCE=BASE/"source/src/disk_init_exec_pending_owners_v1.hepta"
OUT=BASE/"compile-attempt-01"
ORIGINAL=Path("/tmp/HeptaKernel-terminal-tables-532aafcf-v1/original-compiler-restored/selected-toolchains/profiles/disjoint/compiler-rebuilt-2")
READERS=Path("/tmp/HeptaKernel-terminal-tables-532aafcf-v1/original-compiler-restored/attempt-02/build/inputs/tests")
DIGEST="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
EXPORT="native_disk_init_exec_pending_owners_v1";PROVIDER="native_disk_init_exec_terminal_tables_v1"
sha=lambda raw:hashlib.sha256(raw).hexdigest()
OUT.mkdir(parents=True,exist_ok=False)
compiler_bytes=ORIGINAL.read_bytes();assert len(compiler_bytes)==853923 and sha(compiler_bytes)==DIGEST
compiler=OUT/"original-disjoint-compiler";compiler.write_bytes(compiler_bytes);compiler.chmod(0o755)
raw=SOURCE.read_bytes();assert len(raw)==3767 and sha(raw)=="1c902c7777194cda576b10241657b694fb40d4f66055d89794856f057a387281"
(OUT/"stdin.hepta").write_bytes(raw)
records=[]
for index in range(2):
 argv=[str(compiler)];p=subprocess.run(argv,input=raw,cwd=OUT,env={"PATH":""},capture_output=True,timeout=60)
 (OUT/f"compile-{index+1}.stdout").write_bytes(p.stdout);(OUT/f"compile-{index+1}.stderr").write_bytes(p.stderr)
 item={"argv":argv,"cwd":str(OUT),"env":{"PATH":""},"returncode":p.returncode,"stdout_bytes":len(p.stdout),"stdout_sha256":sha(p.stdout),"stderr_bytes":len(p.stderr),"stderr_sha256":sha(p.stderr),"stdin_bytes":len(raw),"stdin_sha256":sha(raw)}
 (OUT/f"compile-{index+1}.command.json").write_text(json.dumps(item,indent=2)+"\n")
 records.append(item);assert p.returncode==0 and not p.stderr,item
assert (OUT/"compile-1.stdout").read_bytes()==(OUT/"compile-2.stdout").read_bytes()
namespace={"Path":Path,"struct":struct}
selected=[]
for filename,name in [("hia_link_scalar_support.py","elf"),("hia_link_views_support.py","abi_records")]:
 original=(READERS/filename).read_bytes();(OUT/filename).write_bytes(original)
 tree=ast.parse(original.decode());nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name];assert len(nodes)==1
 assert not any(isinstance(n,(ast.Import,ast.ImportFrom)) for n in ast.walk(nodes[0]))
 assert not any(isinstance(n,ast.Name) and n.id in {"subprocess","ctypes","mmap","C","exec","eval","__import__"} for n in ast.walk(nodes[0]))
 closure=ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[]))
 exec(compile(closure,filename+"#pure-"+name,"exec"),namespace)
 selected.append({"path":filename,"sha256":sha(original),"bytes":len(original),"only_ast_function":name})
obj=(OUT/"compile-1.stdout").read_bytes();elf=namespace["elf"](obj);abi=namespace["abi_records"](OUT/"compile-1.stdout")

assert len(abi)==2
for row,kind,name,calls in zip(abi,[2,1],[EXPORT,PROVIDER],[0,1],strict=True):
 assert row["kind"]==kind and row["name"]==name and row["calls"]==calls
 assert row["parameters"]==[1,6,7] and row["register_words"]==5 and row["result"]==1 and row["effects"]==14 and row["contract"]==1
 symbol=elf["records"][row["symbol"]];assert symbol["name"]==name and symbol["info"]==18
 if kind==1:assert symbol["section"]==0 and symbol["value"]==symbol["size"]==0
 else:
  section=elf["sections"][".text"];assert symbol["section"]==section["index"]
  assert symbol["size"]>0 and 0<=symbol["value"]<section["size"]
  assert symbol["value"]+symbol["size"]<=section["size"]
rel=elf["sections"][".rela.text"];assert rel["size"]==24 and rel["stride"]==24
offset,info,addend=struct.unpack("<QQq",rel["data"])
assert info&0xffffffff==4 and addend==-4
assert elf["records"][info>>32]["name"]==PROVIDER and 0<offset<len(elf["sections"][".text"]["data"])-3
report={"schema":"heptakernel.exec-pending-owners-compile-static.v1","status":"COMPILED_STATIC_ABI","records":records,"compiler":{"bytes":len(compiler_bytes),"sha256":DIGEST,"original_path":str(ORIGINAL),"copied_mode":0o755,"copied_bytes_equal":compiler.read_bytes()==compiler_bytes},"source":{"bytes":len(raw),"sha256":sha(raw)},"object":{"bytes":len(obj),"sha256":sha(obj),"identical_compiler_outputs":True,"text_bytes":len(elf["sections"][".text"]["data"]),"text_sha256":sha(elf["sections"][".text"]["data"]),"abi":abi,"rel32":{"offset":offset,"addend":addend,"target":PROVIDER},"complete_symbol_binding":True},"pure_readers":selected,"generated_subject_executions":0,"guest_executions":0,"link_performed":False,"complete_graph_stack":"UNQUALIFIED","runtime_qualified":False,"default_runtime_adopted":False}
(OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
