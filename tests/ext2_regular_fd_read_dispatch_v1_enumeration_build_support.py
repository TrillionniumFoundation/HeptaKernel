#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose ordinary typed read/pread dispatch with the retained seven-object graph."""
from __future__ import annotations
import argparse,ast,hashlib,json,os,shutil,struct,subprocess,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import directory_workspace327_claim_retirement_build_support as foundation
import ext2_dir_fd_owner_support as legacy
import ext2_dir_fd_stat_owner_v1_build_support as fstat
import ext2_dir_owned_enumeration_support as enumeration
import author_ext2_regular_fd_read_dispatch_v1 as author
import author_ext2_regular_read_owner_v1 as read_author
import ext2_regular_fd_seek_owner_v1_enumeration_build_support as seek_ancestor
import ext2_regular_read_owner_v1_enumeration_build_support as read_ancestor
import author_ext2_dir_fd_stat_enumeration_stack_v1 as enum_stack
from hia_link_views_support import abi_records
sha,identity,elf=foundation.sha,foundation.identity,foundation.elf
disjoint,stack,unified=foundation.disjoint,foundation.stack,foundation.unified
write_json=foundation.write_json
SOURCE,ABI=ROOT/author.SOURCE_REL,ROOT/author.ABI_REL
# The read provider remains byte-identical; only the owner role adds its import.
READ_SOURCE,READ_ABI=ROOT/read_author.SOURCE_REL,ROOT/read_author.ABI_REL
SCHEMA="heptakernel.ext2-regular-fd-read-dispatch-v1-enumeration-native.v1"
LINK_SCHEMA="heptakernel.ext2-regular-fd-read-dispatch-v1-enumeration-static-link.v1"
LINK_ORDER=("enumeration","owner","coordinator","linear","snapshot","emitter","read")
OWNER_IMPORTS=list(legacy.IMPORTS)+[(read_author.EXPORT,[6,7,7])]
ROLE_EXPORTS={"enumeration":tuple(enumeration.EXPORTS),"owner":tuple(author.EXPORTS),"coordinator":(legacy.coordinator.EXPORT,)}
ROLE_SOURCES={"enumeration":enum_stack.SOURCE,"owner":SOURCE,"coordinator":legacy.coordinator.SOURCE}
ROLE_IMPORT_SITES={"enumeration":[enumeration.IMPORT],"owner":[name for name,_ in OWNER_IMPORTS],
 "coordinator":[name for name,_ in legacy.coordinator.IMPORTS]}
ROLE_RECORDS={"enumeration":[[name,2,[6,7,7],1,14,6,0,1] for name in enumeration.EXPORTS]
 +[[enumeration.IMPORT,1,[6,7,7],1,14,6,1,1]],"owner":[[name,2,[6,7,7],1,14,6,0,1] for name in author.EXPORTS]
 +[[name,1,params,1,14,6,1,1] for name,params in OWNER_IMPORTS],
 "coordinator":[[legacy.coordinator.EXPORT,2,[6,7,7],1,14,6,0,1]]
 +[[name,1,params,1,14,6,1,1] for name,params in legacy.coordinator.IMPORTS]}
for role,source,export,params in legacy.linear.modules():
 ROLE_EXPORTS[role]=(export,);ROLE_SOURCES[role]=source
 ROLE_IMPORT_SITES[role]=[];ROLE_RECORDS[role]=[[export,2,params,1,14,6,0,1]]
ROLE_EXPORTS["read"]=(read_author.EXPORT,)
ROLE_SOURCES["read"]=READ_SOURCE
ROLE_IMPORT_SITES["read"]=[]
ROLE_RECORDS["read"]=[[read_author.EXPORT,2,[6,7,7],1,14,6,0,1]]
ROLE_COMPILERS={role:"disjoint" if role in ("enumeration","owner","coordinator","read") else "views" for role in LINK_ORDER}
COPIED_SOURCE="tests/ext2_dir_fd_stat_owner_v1_build_support.py"
COPIED_FUNCTIONS=("inspect_object","text_bindings","admit_and_link_static","measure_stack","command","files","local_imports")
PARENT_BUILDER=ROOT/"tests/ext2_regular_fd_stat_owner_stack_v1_enumeration_build_support.py"
PARENT_BUILDER_GIT="8a906138455260884fb06e653f9a5177eef60a77"
PARENT_BUILDER_SHA256="674d8a9c2ae607020db8a2f9aeb6b485c93ecd6a924d80953c19956407574fa1"
SEEK_PARENT_BUILDER=ROOT/"tests/ext2_regular_fd_seek_owner_v1_enumeration_build_support.py"
SEEK_PARENT_BUILDER_GIT="f8eea64617457ca34065480d6e02509dd4da5bb3"
SEEK_PARENT_BUILDER_SHA256="f9b0be8ff3c9840cedf3af66205d0dd8b03c8873e41cf297e1421a3438c2e70f"
READ_PARENT_BUILDER=ROOT/"tests/ext2_regular_read_owner_v1_enumeration_build_support.py"
READ_PARENT_BUILDER_GIT="70b54e236eb4558b2fa75766b3db5abfe596f51d"
READ_PARENT_BUILDER_SHA256="0611674abc879081801fd93fd6d01519d1efa5b6bc6c2f3161ac865520def305"
READ_PARENT_GRAPH_CHECKPOINT="fcf297f8b41c73b3e71e278e692b2b76d3477942"
# Published source-only checkpoint; fresh graph and native qualification remain separate.
DISPATCH_SOURCE_CHECKPOINT="4a259c859a8b46ceecc690462bbfde3530dc8d66"
DISPATCH_SOURCE_GITS={
 "src/ext2_regular_fd_read_dispatch_v1.hepta": "ef964213466e4d93acd63a9c4b21e89b4220e1af",
 "compatibility/native-ext2-regular-fd-read-dispatch-v1-abi.json": "643b6aac669cff76193a7c4292240abb11fc790a",
 "tools/author_ext2_regular_fd_read_dispatch_v1.py": "1dceb0b632ec596f608dfe85f539085e1992724b",
 "tests/ext2_regular_fd_read_dispatch_v1_reference.py": "105121b82ffe97d6d2eb5715d3a3daf63a952d2c",
 "tests/ext2_regular_fd_read_dispatch_v1_cases.py": "fc2e071a4572884a32de241da3b3c241826676c3",
 "tests/test_ext2_regular_fd_read_dispatch_v1_models.py": "19089173eb0955accc7c8a820b1717dfbc128964",
 "tests/test_author_ext2_regular_fd_read_dispatch_v1.py": "dcec30f66b69af119570d0d6a55e237e6baec875",
 "docs/native-ext2-regular-fd-read-dispatch-v1.md": "175cdc25050e7729d8410e691b2ea2f1745dcf65"
}
READ_SOURCE_CHECKPOINT="5e18e34401a9d7c10fb0eb205372b3b6a7161f8a"
READ_SOURCE_GITS={
 "src/ext2_regular_read_owner_v1.hepta":"b8779ddb1189fd07e3f498858b12672fab6a80e7",
 "compatibility/native-ext2-regular-read-owner-v1-abi.json":"6e9336b4327a66a5872bd3dbb9ad31fa908da365",
 "tools/author_ext2_regular_read_owner_v1.py":"6996f362e8efde96f5c9602fee54191e8aa95a49",
 "tests/test_author_ext2_regular_read_owner_v1.py":"3251b59fdd2cbfe2a1c5dc2e951bf54ec164e82c",
 "docs/native-ext2-regular-read-owner-v1.md":"e34d272c476845da3681b6d9eeecef0a812b597d",
 "tests/ext2_regular_read_owner_v1_reference.py":"151f2fcd6eaf0310443ca14ecc88bb6be32c5236",
 "tests/ext2_regular_read_owner_v1_cases.py":"ac86f243a7683c60c4e931991ee7fda6ae344724",
 "tests/test_ext2_regular_read_owner_v1_models.py":"aa38e5f7727de813e3d7cf16f14dd51817e890f4",
}

def composition(roles):
 roles=tuple(roles);assert roles==LINK_ORDER
 exports=tuple(name for role in roles for name in ROLE_EXPORTS[role])
 assert len(roles)==7 and len(exports)==len(set(exports))==11
 assert sum(len(ROLE_RECORDS[r]) for r in roles)==18
 assert sum(len(ROLE_IMPORT_SITES[r]) for r in roles)==7
 assert sum(32+320*len(ROLE_RECORDS[r]) for r in roles)==5984
 return dict(roles=list(roles),exports=list(exports),objects=7,records=18,relocations=7,export_count=11,metadata_bytes=5984)

def role_source(role):
 assert role in LINK_ORDER
 return ROLE_SOURCES[role].read_bytes()

def python_function_bytes(raw,name):
 text=raw.decode()
 rows=[n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef) and n.name==name]
 assert len(rows)==1,name
 return ast.get_source_segment(text,rows[0]).encode()

def source_binding():
 contract=fstat.source_binding();original=enumeration.check_contract()
 read_graph_contract=read_ancestor.source_binding()
 read_graph_ancestor=READ_PARENT_BUILDER.read_bytes()
 assert len(read_graph_ancestor)==39486 and sha(read_graph_ancestor)==READ_PARENT_BUILDER_SHA256
 assert hashlib.sha1(b"blob "+str(len(read_graph_ancestor)).encode()+b"\0"+read_graph_ancestor).hexdigest()==READ_PARENT_BUILDER_GIT
 assert Path(read_ancestor.__file__).resolve()==READ_PARENT_BUILDER
 assert tuple(read_ancestor.LINK_ORDER)==LINK_ORDER
 for role in LINK_ORDER:
  assert ROLE_EXPORTS[role]==read_ancestor.ROLE_EXPORTS[role]
  assert ROLE_COMPILERS[role]==read_ancestor.ROLE_COMPILERS[role]
  if role!="owner":
   assert ROLE_SOURCES[role]==read_ancestor.ROLE_SOURCES[role]
   assert ROLE_IMPORT_SITES[role]==read_ancestor.ROLE_IMPORT_SITES[role]
   assert ROLE_RECORDS[role]==read_ancestor.ROLE_RECORDS[role]
 assert ROLE_SOURCES["owner"]!=read_ancestor.ROLE_SOURCES["owner"]
 assert ROLE_IMPORT_SITES["owner"]==read_ancestor.ROLE_IMPORT_SITES["owner"]+[read_author.EXPORT]
 assert ROLE_RECORDS["owner"]==read_ancestor.ROLE_RECORDS["owner"]+[[read_author.EXPORT,1,[6,7,7],1,14,6,1,1]]
 assert author.READ_IMPORT==read_author.EXPORT
 seek_contract=read_graph_contract["original_six_object_seek_source_provenance"]
 seek_graph_ancestor=SEEK_PARENT_BUILDER.read_bytes()
 assert len(seek_graph_ancestor)==34956 and sha(seek_graph_ancestor)==SEEK_PARENT_BUILDER_SHA256
 assert hashlib.sha1(b"blob "+str(len(seek_graph_ancestor)).encode()+b"\0"+seek_graph_ancestor).hexdigest()==SEEK_PARENT_BUILDER_GIT
 assert Path(seek_ancestor.__file__).resolve()==SEEK_PARENT_BUILDER
 assert tuple(seek_ancestor.LINK_ORDER)==LINK_ORDER[:-1]
 read_authorship=read_author.check()
 read_abi=json.loads(READ_ABI.read_bytes())
 assert read_abi["exports"]==[read_author.EXPORT] and read_abi["imports"]==[]
 assert read_abi["profile"]=="hepta.hia.program.disjoint.v1"
 assert read_abi["parameters"]==["image:readbuf","context:mutbuf","output:mutbuf"]
 assert read_abi["parameter_codes"]==[6,7,7]
 assert (read_abi["result"],read_abi["effects"],read_abi["register_words"],read_abi["contract"])==(1,14,6,1)
 assert (read_abi["roots"]["context_bytes"],read_abi["roots"]["output_bytes"])==(1336192,4096)
 assert read_abi["integration"]["dispatcher_connected"] is False
 assert read_authorship["functions"]==34
 assert (read_authorship["unchanged_complete_owner_helpers"],read_authorship["complete_mapper_function_inverses"])==(29,4)
 published_read_inputs={}
 for name,wanted_git in READ_SOURCE_GITS.items():
  path=ROOT/name;raw=path.read_bytes()
  assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==wanted_git,name
  published_read_inputs[name]=dict(identity(path),git_blob=wanted_git)
 graph_ancestor=PARENT_BUILDER.read_bytes()
 assert len(graph_ancestor)==34211 and sha(graph_ancestor)==PARENT_BUILDER_SHA256
 assert hashlib.sha1(b"blob "+str(len(graph_ancestor)).encode()+b"\0"+graph_ancestor).hexdigest()==PARENT_BUILDER_GIT
 owner_read_dispatch_authorship=author.check()
 assert owner_read_dispatch_authorship["functions"]==128
 assert owner_read_dispatch_authorship["unchanged_complete_parent_functions"]==126
 assert owner_read_dispatch_authorship["complete_source_inverse"] is True
 assert owner_read_dispatch_authorship["added_import"]==read_author.EXPORT
 assert isinstance(DISPATCH_SOURCE_CHECKPOINT,str) and len(DISPATCH_SOURCE_CHECKPOINT)==40
 assert len(DISPATCH_SOURCE_GITS)==8
 published_dispatch_inputs={}
 for name,wanted_git in DISPATCH_SOURCE_GITS.items():
  path=ROOT/name;raw=path.read_bytes()
  assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==wanted_git,name
  published_dispatch_inputs[name]=dict(identity(path),git_blob=wanted_git)
 stack_authorship=enum_stack.check()
 active_abi=json.loads(enum_stack.ABI.read_bytes())
 assert tuple(enum_stack.EXPORTS)==tuple(enumeration.EXPORTS)
 assert active_abi["exports"]==enumeration.EXPORTS
 assert active_abi["profile"]=="hepta.hia.program.disjoint.v1"
 assert active_abi["parameters"]==["image:readbuf","owner:mutbuf","system:mutbuf"]
 assert active_abi["parameter_codes"]==[6,7,7]
 assert (active_abi["result"],active_abi["effects"],active_abi["register_words"],active_abi["contract"])==(1,14,6,1)
 assert active_abi["imports"]==[dict(name=enumeration.IMPORT,parameters=[6,7,7],result=1,
  register_words=6,effects=14,contract=1,source_call_sites=1)]
 assert enumeration.IMPORT in legacy.EXPORTS
 assert list(author.EXPORTS)==legacy.EXPORTS+["native_ext2_regular_fd_open_v1"]
 owner_abi=json.loads(ABI.read_bytes())
 assert owner_abi["exports"]==list(author.EXPORTS)
 assert owner_abi["profile"]=="hepta.hia.program.disjoint.v1"
 assert owner_abi["parameters"]==["image:readbuf","context:mutbuf","output:mutbuf"]
 assert owner_abi["parameter_codes"]==[6,7,7]
 assert (owner_abi["result"],owner_abi["effects"],owner_abi["register_words"],owner_abi["contract"])==(1,14,6,1)
 assert owner_abi["imports"]==[dict(name=name,parameters=params,result=1,register_words=6,
  effects=14,contract=1,source_call_sites=1) for name,params in OWNER_IMPORTS]
 current=Path(__file__).read_bytes();source=(ROOT/COPIED_SOURCE).read_bytes();copies={}
 for name in COPIED_FUNCTIONS:
  old=python_function_bytes(source,name);new=python_function_bytes(current,name)
  assert old==new==python_function_bytes(graph_ancestor,name)==python_function_bytes(seek_graph_ancestor,name)==python_function_bytes(read_graph_ancestor,name),name
  copies[name]=dict(bytes=len(old),sha256=sha(old),whole_function_byte_identical=True)
 for role in LINK_ORDER:
  profile=b"hepta.hia.program.disjoint.v1" if ROLE_COMPILERS[role]=="disjoint" else b"hepta.hia.program.link-views.v1"
  assert role_source(role).split(b"\n",1)[0]==b"hia-asm.v1 "+profile+b" selfhost_elf"
 result=dict(active_read_provider_contract=dict(source=identity(READ_SOURCE),abi=identity(READ_ABI),
   author=identity(Path(read_author.__file__).resolve()),authorship=read_authorship,
   source_checkpoint=READ_SOURCE_CHECKPOINT,published_inputs=published_read_inputs),
  original_seven_object_standalone_read_source_provenance=read_graph_contract,
  original_seven_object_standalone_read_builder=dict(identity(READ_PARENT_BUILDER),git_blob=READ_PARENT_BUILDER_GIT),
  original_seven_object_standalone_read_graph_checkpoint=READ_PARENT_GRAPH_CHECKPOINT,
  original_seven_object_provenance_is_not_active_dispatch_qualification=True,
  original_six_object_seek_source_provenance=seek_contract,
  original_six_object_seek_builder=dict(identity(SEEK_PARENT_BUILDER),git_blob=SEEK_PARENT_BUILDER_GIT),
  original_six_object_seek_provenance_is_not_active_seven_object_qualification=True,
  six_non_owner_role_contracts_unchanged=True,
  retained_read_provider_export=read_author.EXPORT,
  read_provider_external_imports=[],read_dispatcher_connection_declared=True,
  read_source=identity(READ_SOURCE),read_abi=identity(READ_ABI),
  active_regular_read_dispatch_owner_contract=dict(source=identity(SOURCE),abi=identity(ABI),
   author=identity(Path(author.__file__).resolve()),authorship=owner_read_dispatch_authorship,
   source_checkpoint=DISPATCH_SOURCE_CHECKPOINT,published_inputs=published_dispatch_inputs),
  original_regular_stack_graph_source_provenance=dict(builder=identity(PARENT_BUILDER),git_blob=PARENT_BUILDER_GIT),
  original_regular_stack_graph_provenance_is_not_active_provider_qualification=True,
  original_fstat_owner_source_provenance=contract,
  original_fstat_owner_provenance_is_not_active_provider_qualification=True,
  original_enumeration_source_provenance=original,
  original_owner_provenance_is_not_active_provider_qualification=True,
  active_enumeration_contract=dict(source=identity(enum_stack.SOURCE),abi=identity(enum_stack.ABI),
   author=identity(Path(enum_stack.__file__).resolve()),authorship=stack_authorship),
  source=identity(SOURCE),abi=identity(ABI),composition=composition(LINK_ORDER),
  complete_original_providers=True,preserved_verifier_functions=copies,
  fstat_output_root_bytes=4096,stat_prefix_bytes=144,enumeration_owner_root_bytes=1336192,
  enumeration_system_root_bytes=122880,subject_execution_qualified=False,
  privileged_subject_operations=0,guest_executions=0,default_runtime_adopted=False)
 assert json.loads(json.dumps(result,sort_keys=True))==result
 return result

def source_paths():
 paths=set(read_ancestor.source_paths())|set(seek_ancestor.source_paths())|set(fstat.source_paths())|set(enumeration.source_paths())
 paths.update((SOURCE,ABI,Path(__file__).resolve(),Path(author.__file__).resolve(),ROOT/COPIED_SOURCE,PARENT_BUILDER,
  enum_stack.SOURCE,enum_stack.ABI,Path(enum_stack.__file__).resolve(),
  ROOT/"tests/test_author_ext2_dir_fd_stat_enumeration_stack_v1.py",
  ROOT/"tests/test_author_ext2_regular_fd_stat_owner_v1.py",
  ROOT/"tests/test_author_ext2_regular_fd_stat_owner_stack_v1.py"))
 paths.update(ROOT/p for p in author.PINS);paths.update(ROOT/p for p in enum_stack.PINS)
 paths.update(author.source_paths())
 paths.update(read_author.source_paths())
 paths.update(ROOT/name for name in READ_SOURCE_GITS)
 paths.update(ROOT/name for name in DISPATCH_SOURCE_GITS)
 paths.add(READ_PARENT_BUILDER)
 paths.update((READ_SOURCE,READ_ABI,Path(read_author.__file__).resolve(),SEEK_PARENT_BUILDER))
 paths.update(ROOT/name for name in read_author.PINS)
 paths.update(ROLE_SOURCES.values())
 paths|=local_imports(paths)
 assert all(p.is_file() and p.is_relative_to(ROOT) for p in paths)
 return sorted(paths)

def qualifiers(compilers):
 for row in compilers.values():assert identity(row["path"])==row
 return legacy.qualify(compilers["core"]["path"],Path(compilers["views"]["path"]).parent,
   Path(compilers["disjoint"]["path"]).parent)

def snapshot_sources(output):
 rows={}
 for path in source_paths():
  raw=path.read_bytes();destination=output/"inputs"/path.relative_to(ROOT)
  destination.parent.mkdir(parents=True,exist_ok=True);destination.write_bytes(raw)
  source_mode=path.stat().st_mode&0o777;destination.chmod(source_mode)
  assert (destination.stat().st_mode&0o777)==source_mode==(path.stat().st_mode&0o777)
  assert destination.read_bytes()==path.read_bytes()==raw
  rows[str(path.relative_to(ROOT))]=identity(path)
 return rows

def verify_sources(result):
 assert set(result["source_inputs"])=={str(p.relative_to(ROOT)) for p in source_paths()}
 output=Path(result["output"])
 for name,row in result["source_inputs"].items():
  assert identity(ROOT/name)==row
  assert (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes()
 assert source_binding()==result["binding"]

def compile_pair(result,output,role,compiler):
 directory=output/"objects";directory.mkdir(exist_ok=True)
 source=role_source(role);(directory/(role+".hepta")).write_bytes(source);raws=[]
 for index in range(2):
  raws.append(command(result,output,role+f".compile-{index}",[compiler],input_bytes=source,env={"PATH":""},timeout=120))
 assert raws[0]==raws[1]
 path=directory/(role+".o");path.write_bytes(raws[0]);section=elf(raws[0])["sections"][".text"]
 row=dict(path=str(path),object_sha256=sha(raws[0]),source_sha256=sha(source),
  compiler_sha256=sha(Path(compiler).read_bytes()),text_bytes=section["size"],
  text_sha256=sha(section["data"]),empty_PATH_identical_compiles=2,abi=abi_records(path))
 inspect_object(row,role)
 return row

def verify(result):
 assert result["schema"]==SCHEMA and result["status"]=="COMPILED"
 output=Path(result["output"]);verify_sources(result)
 assert result["qualifications"]==qualifiers(result["compilers"])
 assert result["output_files"]==files(output)
 assert len(result["commands"])==14 and set(result["objects"])==set(LINK_ORDER)
 for role,row in result["objects"].items():
  assert (output/"objects"/(role+".hepta")).read_bytes()==role_source(role)
  assert row["source_sha256"]==sha(role_source(role))
  compiler=result["compilers"][ROLE_COMPILERS[role]]
  assert row["compiler_sha256"]==compiler["sha256"]
  for index in range(2):
   label=role+f".compile-{index}";call=next(r for r in result["commands"] if r["label"]==label)
   assert call["started"] and not call["timed_out"] and call["returncode"]==0
   assert call["environment"]=={"PATH":""} and call["argv"]==[compiler["path"]]
   assert Path(call["stdout"]["path"]).read_bytes()==Path(row["path"]).read_bytes()
   assert Path(call["stderr"]["path"]).read_bytes()==b""
  inspect_object(row,role)
 rows=[result["objects"][r] for r in LINK_ORDER]
 assert result["static_text_binding"]==text_bindings(rows,result["graph"]["linked"]["path"])
 assert result["stack"]==measure_stack(result["graph"]["linked"]["path"])
 gate=result["graph"]["prelink"];admission=output/"admission"
 assert (gate["objects"],gate["records"],gate["relocations"],gate["code"])==(7,18,7,0)
 assert (admission/"bundle.bin").read_bytes()==unified.bundle([Path(r["path"]).read_bytes() for r in rows])
 answer=(admission/"gate-output.bin").read_bytes()
 assert len(answer)==256 and answer[:8]==b"HIALVO01"
 assert struct.unpack_from("<3Q",answer,8)==tuple(result["binding"]["composition"][name]
  for name in ("objects","records","relocations"))
 order=list(struct.unpack_from("<7Q",answer,32));assert sorted(order)==list(range(7))
 assert answer[88:]==bytes(168)
 providers={name:index for index,role in enumerate(LINK_ORDER) for name in ROLE_EXPORTS[role]}
 assert all(order.index(providers[name])<order.index(index)
            for index,role in enumerate(LINK_ORDER) for name in ROLE_IMPORT_SITES[role])
 assert result["subject_host_calls"]==result["privileged_subject_operations"]==result["guest_executions"]==0
 assert result["actual_hia_compiler_processes"]==15 and result["actual_native_gate_calls"]==1
 return result

def build(output,*,core_compiler,views_compiler_dir,disjoint_compiler_dir):
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 result=dict(schema=SCHEMA,status="RUNNING",output=str(output),commands=[],objects={},
  actual_hia_compiler_processes=0,actual_native_gate_calls=None,
  subject_library_loaded=False,subject_host_calls=0,privileged_subject_operations=0,
  guest_executions=0,physical_page_accesses=0,default_runtime_adopted=False,full_linux_acceptance="HOLD")
 process_events=[];active=[True]
 def audit(event,args):
  if active[0] and event=="subprocess.Popen":
   executable,argv,cwd,env=args
   row=dict(executable=os.fsdecode(executable),argv=list(map(os.fsdecode,argv)),
    cwd=None if cwd is None else os.fsdecode(cwd),PATH=None if env is None else env.get("PATH"))
   process_events.append(row)
   with (output/"process-events.jsonl").open("a") as stream:stream.write(json.dumps(row,sort_keys=True)+"\n")
 sys.addaudithook(audit)
 try:
  result["binding"]=source_binding();result["source_inputs"]=snapshot_sources(output)
  paths=dict(core=Path(core_compiler).resolve(),views=Path(views_compiler_dir).resolve()/"compiler-rebuilt-2",
             disjoint=Path(disjoint_compiler_dir).resolve()/"compiler-rebuilt-2")
  result["compilers"]={name:identity(path) for name,path in paths.items()}
  result["qualifications"]=qualifiers(result["compilers"])
  result["python"]=identity(Path(sys.executable).resolve());result["python_version"]=sys.version
  for role in LINK_ORDER:result["objects"][role]=compile_pair(result,output,role,paths[ROLE_COMPILERS[role]])
  admission=output/"admission";admission.mkdir();rows=[result["objects"][role] for role in LINK_ORDER]
  result["graph"]=admit_and_link_static(paths["core"],admission,rows);result["actual_native_gate_calls"]=1
  result["static_text_binding"]=text_bindings(rows,result["graph"]["linked"]["path"])
  result["stack"]=measure_stack(result["graph"]["linked"]["path"],receipt_path=output/"standalone-stack.json")
  compiler_events=[e for e in process_events if e["executable"] in {str(p) for p in paths.values()}]
  assert len(compiler_events)==15 and all(e["PATH"]=="" for e in compiler_events)
  result["actual_hia_compiler_processes"]=15;result["status"]="COMPILED"
  result["output_files"]=files(output);verify(result)
 except BaseException as error:
  result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
 finally:
  active[0]=False
  subject_started=sum(row["started"] for row in result["commands"])
  core_path=result.get("compilers",{}).get("core",{}).get("path")
  gate_attempts=sum(e["executable"]==core_path for e in process_events)
  result["subject_hia_processes_started"]=subject_started
  result["gate_hia_launch_audit_events"]=gate_attempts
  if result["status"]!="COMPILED":
   result["actual_hia_compiler_processes"]=subject_started if not gate_attempts else None
   result["hia_process_count_bounds"]=[subject_started,subject_started+gate_attempts]
   answer=output/"admission/gate-output.bin"
   result["actual_native_gate_calls"]=1 if answer.is_file() else (0 if not gate_attempts else None)
  result["process_events"]=process_events
  result["output_files"]=files(output);write_json(output/"report.json",result)
 return result

def inspect_object(row,role):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert role in LINK_ORDER
    wanted_exports=ROLE_EXPORTS[role]
    sites_wanted=ROLE_IMPORT_SITES[role];wanted_imports=set(sites_wanted)
    assert set(exports)==set(wanted_exports)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==wanted_imports and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    expected=ROLE_RECORDS[role]
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract']] for r in records]==expected
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,32+320*len(expected))
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
    assert relocation['size']==24*len(sites_wanted)
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    names=[];sites=[]
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32];assert symbol['section']==0 and symbol['name'] in wanted_imports
        names.append(symbol['name']);sites.append(offset)
    assert sorted(names)==sorted(sites_wanted) and len(set(sites))==len(sites_wanted)
    assert row['source_sha256']==sha(role_source(role))
    return raw,parsed,exports,records

def text_bindings(rows,library,*,roles=LINK_ORDER):
    spec=composition(roles);roles=spec['roles'];assert len(rows)==spec['objects']
    inspected=[inspect_object(row,role) for role,row in zip(roles,rows,strict=True)]
    linked_raw=Path(library).read_bytes();assert linked_raw[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',linked_raw,16)==(3,62,1)
    final=elf(linked_raw);results={};intervals=[];metadata=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']==final['sections']['.text']['index']}==set(spec['exports'])
    for role,row,(raw,parsed,exports,records) in zip(roles,rows,inspected,strict=True):
        wanted=ROLE_IMPORT_SITES[role];count=len(wanted)
        section=parsed['sections']['.text'];bases={final['symbols'][name]['value']-s['value'] for name,s in exports.items()}
        assert len(bases)==1;base=bases.pop();expected=bytearray(section['data']);calls=[];names=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''));assert relocation['size']==24*count
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in wanted
            destination=final['symbols'][target]['value'];displacement=destination+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31);struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement));names.append(target)
        assert sorted(names)==sorted(wanted)
        final_text=final['sections']['.text'];at=base-final_text['address']
        assert 0<=at and at+len(expected)<=final_text['size']
        assert final_text['data'][at:at+len(expected)]==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name];assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0;metadata.append(raw_meta['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),linked_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=s['value'],bytes=s['size']) for name,s in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi'];assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,spec['metadata_bytes'])
    assert section['data']==b''.join(metadata)
    for role in set(roles)&{'e820','reservation'}:
        assert results[role]['original_text_sha256']==results[role]['linked_text_sha256']
    assert sum(len(row['relocations']) for row in results.values())==spec['relocations']
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_original_provider_objects_preserved=True,
        all_declared_exports_preserved=True,complete_export_count=spec['export_count'],only_declared_rel32_changed=True,
        metadata=dict(bytes=spec['metadata_bytes'],sha256=sha(section['data']),alignment=8,explicit_link_order=list(roles),
            record_counts=[len(ROLE_RECORDS[role]) for role in roles],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        linked_file_bytes_only=True,subject_library_loaded=False,
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def admit_and_link_static(core_compiler,output,rows,*,roles=LINK_ORDER):
    """Run the unchanged cap24 gate, then link subject bytes without loading them.

    The published gate retains its existing native loader and execution. Only
    the explicitly enumerated one- or three-object subjects use this static-only link; no CDLL is constructed
    for their library and no subject export is exposed to a host caller.
    """
    spec=composition(roles);roles=spec['roles']
    output=Path(output).resolve();paths=[Path(row['path']) for row in rows]
    hashes=[row['object_sha256'] for row in rows];assert len(paths)==spec['objects']
    tools={}
    for name in ('ld','nm'):
        executable=shutil.which(name);assert executable,name
        tools[name]=identity(Path(executable).resolve())
    attempt=dict(schema=LINK_SCHEMA,status='FAIL',
        tools=tools,commands=[],subject_library_loaded=False,subject_entry_calls=0)
    def command(label,arguments,*,pass_fds=()):
        stdout=output/(label+'.stdout');stderr=output/(label+'.stderr')
        with stdout.open('xb') as out,stderr.open('xb') as err:
            result=subprocess.run(arguments,stdout=out,stderr=err,timeout=60,pass_fds=pass_fds)
        row=dict(label=label,arguments=arguments,returncode=result.returncode,
            stdout=identity(stdout),stderr=identity(stderr))
        attempt['commands'].append(row)
        write_json(output/'static-link-report.json',attempt)
        assert result.returncode==0,row
        return stdout.read_bytes()
    try:
        with unified.sealed_objects(paths,hashes) as snapshot:
            gate_library,gate,receipt=unified.load_unified_gate(output,core_compiler)
            assert (receipt['object_capacity'],receipt['output_bytes'])==(24,256)
            payload=unified.bundle(snapshot['payloads']);(output/'bundle.bin').write_bytes(payload)
            code,answer,workspace=unified.gate_call(gate,payload)
            (output/'gate-output.bin').write_bytes(answer);(output/'gate-workspace.bin').write_bytes(workspace)
            assert code==0 and answer[:8]==b'HIALVO01',(code,answer.hex())
            records=[record for path in snapshot['paths'] for record in abi_records(path)]
            relocations=sum(elf(raw)['sections'].get('.rela.text',dict(size=0))['size']//24 for raw in snapshot['payloads'])
            assert struct.unpack_from('<3Q',answer,8)==(len(rows),len(records),relocations)==(spec['objects'],spec['records'],spec['relocations'])
            order=list(struct.unpack_from('<'+str(len(rows))+'Q',answer,32));assert sorted(order)==list(range(len(rows)))
            assert len(answer)==256 and answer[32+8*len(rows):]==bytes(224-8*len(rows))
            assert all(row['contract']==1 and row['register_words']<=6 for row in records)
            unified.verify_originals(paths,snapshot['payloads'])
            linked_dir=output/'linked';linked_dir.mkdir()
            shared=linked_dir/(spec['exports'][0]+'.so')
            command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
                '-z','noexecstack','-o',str(shared),*map(str,snapshot['paths'])],
                pass_fds=snapshot['descriptors'])
            assert command('subject-undefined-symbols',[tools['nm']['path'],'-u',str(shared)]).strip()==b''
            raw=shared.read_bytes();assert raw[:6]==b'\x7fELF\x02\x01'
            assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
            final=elf(raw);assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
            binding=text_bindings(rows,shared,roles=roles)
            unified.verify_originals(paths,snapshot['payloads'])
            for row in tools.values():assert identity(row['path'])==row
            linked=dict(path=str(shared),shared_sha256=sha(raw),
                admitted_objects_match_linked_objects=True,complete_linked_text_unchanged=True,
                subject_library_loaded=False,subject_entry_calls=0,undefined_symbols=[],
                bindings=[binding['objects'][name] for name in roles])
            prelink=dict(code=code,objects=spec['objects'],records=spec['records'],relocations=spec['relocations'],order=order,native_gate=receipt,
                profile=receipt['profile'],object_capacity=24,output_bytes=256,selected_by_object_count=True,
                input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace),
                complete_readonly_input_unchanged=True,immutable_link_inputs=True,
                admitted_object_sha256=snapshot['sha256'],linux_memfd_seals=snapshot['seals'])
        attempt.update(status='STATIC_LINKED',prelink=prelink,linked=linked)
        return dict(prelink=prelink,linked=linked)
    except BaseException as error:
        attempt['error']=repr(error);raise
    finally:write_json(output/'static-link-report.json',attempt)

def measure_stack(library,*,roles=LINK_ORDER,receipt_path=None):
    """Attempt every declared complete export before rejecting any export bound."""
    spec=composition(roles);library=Path(library).resolve();before=identity(library)
    result=dict(schema='heptakernel.default-task-workspace-memory-stack.v1',status='FAIL',library=before,exports={},
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
        standalone_only=True,full_image_four_stack_proofs_required=True,
        physical_bootstrap_stack_not_proved_here=True,resident_fit_proved=False,subject_entry_calls=0,
        declared_export_count=spec['export_count'],export_analysis_attempts=0,complete_export_count=0,
        all_declared_export_analyses_attempted=False,all_declared_complete_export_graphs_analyzed=False)
    try:
        parsed=elf(library.read_bytes());section=parsed['sections']['.text']
        symbols={name:r['value'] for name,r in parsed['symbols'].items()}
        decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
        decoder_id=identity(decoder);policy=stack.load_policy()
        assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
        result.update(checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id)
        instructions=stack.decode(section['data'],section['address'],decoder)
        for name in spec['exports']:
            row=dict(status='FAIL',complete_graph_analyzed=False,policy_passed=False)
            result['exports'][name]=row;result['export_analysis_attempts']+=1;analyzer=None
            try:
                analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
                bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
                complete=bound['bytes']+8;required=3*complete+4096
                row.update(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
                    required_stack_bytes=required,reachable_functions=len(analyzer.functions),
                    critical_chain=bound['chain'],complete_graph_analyzed=True,policy_passed=required<=65536,
                    status='PASS' if required<=65536 else 'FAIL')
                result['complete_export_count']+=1
            except Exception as error:
                row.update(analysis_error=repr(error),analysis_error_type=type(error).__name__)
                if analyzer is not None:
                    row['partial_function_addresses']=sorted(analyzer.functions)
                    row['partial_function_count']=len(analyzer.functions)
            finally:
                if receipt_path is not None:write_json(receipt_path,result)
        analyzed={name:row for name,row in result['exports'].items() if row['complete_graph_analyzed']}
        analysis_failures={name:row for name,row in result['exports'].items() if not row['complete_graph_analyzed']}
        policy_failures={name:row for name,row in analyzed.items() if not row['policy_passed']}
        worst=max(analyzed,key=lambda name:analyzed[name]['required_stack_bytes']) if analyzed else None
        result.update(maximum_export=worst,required_stack_bytes=analyzed[worst]['required_stack_bytes'] if worst else None,
            all_declared_export_analyses_attempted=result['export_analysis_attempts']==spec['export_count'],
            all_declared_complete_export_graphs_analyzed=len(analyzed)==spec['export_count'],
            analysis_failures=analysis_failures,policy_failures=policy_failures,
            aggregate_rejection_after_all_export_attempts=True)
        assert identity(library)==before and identity(decoder)==decoder_id
        assert result['all_declared_export_analyses_attempted']
        assert not analysis_failures and not policy_failures,dict(fixed_stack_bytes=65536,
            minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
            analysis_failures=analysis_failures,failing_complete_export_bounds=policy_failures)
        assert result['all_declared_complete_export_graphs_analyzed']
        result['status']='PASS';return result
    except BaseException as error:
        result['error']=repr(error);raise
    finally:
        if receipt_path is not None:write_json(receipt_path,result)

def command(result,output,label,argv,*,input_bytes=None,env=None,timeout=90,pass_fds=()):
    """Record process creation/return separately, including genuine failures."""
    row=dict(label=label,argv=list(map(str,argv)),cwd=str(output),environment=env,
      launch_attempted=True,started=False,returncode=None,timed_out=False)
    result['commands'].append(row);write_json(output/'report.json',result)
    start=time.monotonic();process=None
    try:
        process=subprocess.Popen(row['argv'],cwd=output,env=env,stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
          stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,pass_fds=pass_fds)
        row['started']=True;write_json(output/'report.json',result)
        try:stdout,stderr=process.communicate(input_bytes,timeout=timeout)
        except subprocess.TimeoutExpired:
            row['timed_out']=True;process.kill();stdout,stderr=process.communicate()
        row['returncode']=process.returncode
        for stream,raw in (('stdout',stdout),('stderr',stderr)):
            p=output/(label+'.'+stream);p.write_bytes(raw);row[stream]=identity(p)
        assert not row['timed_out'] and row['returncode']==0,row
        return stdout
    except BaseException:
        if process is not None and process.poll() is None:
            process.kill();stdout,stderr=process.communicate();row['returncode']=process.returncode
            for stream,raw in (('stdout',stdout),('stderr',stderr)):
                p=output/(label+'.'+stream);p.write_bytes(raw);row[stream]=identity(p)
        raise
    finally:
        row['elapsed_seconds']=time.monotonic()-start;write_json(output/'report.json',result)

def files(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file() and p!=output/'report.json'}

def local_imports(paths):
 seen=set();pending=list(paths)
 while pending:
  path=Path(pending.pop()).resolve()
  if path in seen:continue
  assert path.is_file() and path.is_relative_to(ROOT),str(path)
  seen.add(path)
  if path.suffix!=".py":continue
  for node in ast.walk(ast.parse(path.read_bytes())):
   names=[]
   if isinstance(node,ast.Import):names=[x.name for x in node.names]
   elif isinstance(node,ast.ImportFrom) and node.module:
    names=[node.module,*(node.module+"."+x.name for x in node.names)]
   for name in names:
    suffix=Path(*name.split(".")).with_suffix(".py")
    for candidate in (ROOT/suffix,ROOT/"tests"/suffix,ROOT/"tools"/suffix):
     if candidate.is_file():pending.append(candidate)
 return seen

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 for name in ("core-compiler","views-compiler-dir","disjoint-compiler-dir","output","verify-report"):parser.add_argument("--"+name)
 args=parser.parse_args()
 assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
 if args.verify_report:
  assert not any((args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir,args.output))
  report=verify(json.loads(Path(args.verify_report).read_bytes()));operation="SAVED_READBACK"
 else:
  assert all((args.core_compiler,args.views_compiler_dir,args.disjoint_compiler_dir,args.output))
  report=build(args.output,core_compiler=args.core_compiler,views_compiler_dir=args.views_compiler_dir,
   disjoint_compiler_dir=args.disjoint_compiler_dir)
  operation="FRESH_BUILD"
 print(json.dumps(dict(operation=operation,status=report["status"],objects=len(report["objects"]),
  original_hia_compiler_processes=report["actual_hia_compiler_processes"],
  new_hia_compiler_processes=15 if operation=="FRESH_BUILD" else 0,
  new_native_gate_calls=1 if operation=="FRESH_BUILD" else 0,
  new_subject_host_calls=0,new_privileged_operations=0,new_guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
