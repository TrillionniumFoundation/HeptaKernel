#!/usr/bin/env python3
"""Independent static/data review; never import or execute author, HIA, or compiler."""
import ast
import collections
import hashlib
import json
from pathlib import Path
import re

ROOT=Path("/workspace/scratch/8180d1087e74/heptakernel-8180/brk-admission-source-work")
OUT=Path("/workspace/scratch/8180d1087e74/heptakernel-8180/independent-brk-admission-review")
MANIFEST="7c2259f20261cc75594c5f9f54ff3a02f1f4f945"
ORDINARY="src/disk_init_brk_data_admission.hepta"
VM="src/disk_init_brk_data_vm_frame.hepta"
ABI="compatibility/disk-init-brk-data-admission-abi.json"
VMABI="compatibility/disk-init-brk-data-vm-frame-abi.json"
PROOF="compatibility/disk-init-brk-data-admission-source-proof.json"
AUTHOR="tools/author_disk_init_brk_data_admission.py"
VIEWT={"readbuf","mutbuf"}
INTS={"u8":8,"u16":16,"u32":32,"u64":64,"usize":64}
TYPECODES={"u64":1,"u32":3,"readbuf":6,"mutbuf":7}
EFFECTCODES={"read":2,"write":4,"trap":8,"privilege":16}

def need(v,m):
 if not v:raise ValueError(m)

def identity(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),
  git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())

def parse_params(text,typed=True):
 if not text:return []
 rows=text.split(",")
 return [tuple(x.split(":")) for x in rows] if typed else rows

def funcs(raw):
 found=list(re.finditer(rb"(?ms)^fn (\w+)\([^\n]*\n.*?^end\n",raw))
 need(len(found)==len({m[1] for m in found}),"unique function names")
 return {m[1].decode():m[0] for m in found}

def program(raw):
 text=raw.decode("ascii")
 need(text.endswith("\n") and "\r" not in text and "\0" not in text
      and all(x.strip() for x in text.splitlines()),"canonical HIA text")
 bodies=funcs(raw)
 signatures={}
 imports=[]
 for line in text.splitlines():
  if line.startswith("import "):
   m=re.fullmatch(r"import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)",line)
   need(m is not None,"import syntax")
   name,params,result,eff=m.groups()
   need(name not in signatures,"unique import")
   signatures[name]=(parse_params(params,False),result,set(filter(None,eff.split(","))))
   imports.append(name)
 for name,body in bodies.items():
  line=body.decode().splitlines()[0]
  m=re.fullmatch(r"fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)",line)
  need(m is not None and m[1]==name,"function signature")
  signatures[name]=([t for _,t in parse_params(m[2])],m[3],set(filter(None,m[4].split(","))))
 exports=text.splitlines()[1]
 need(exports.startswith("exports(") and exports.endswith(")"),"export syntax")
 exports=exports[8:-1].split(",")
 need(set(exports)<=set(bodies) and len(exports)==len(set(exports)),"unique defined exports")
 counters=collections.Counter(functions=len(bodies),imports=len(imports),exports=len(exports))
 operation_counts=collections.Counter()
 per_fn={}
 external_calls=collections.Counter()
 full_calls=[]
 for name,body in bodies.items():
  lines=body.decode().splitlines();head=re.fullmatch(
   r"fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)",lines[0])
  blocks={}
  for line in lines[1:-1]:
   if line.startswith("block "):
    m=re.fullmatch(r"block (\w+)\(([^)]*)\)",line);need(m is not None,"block syntax")
    label=m[1];need(label not in blocks,"unique block")
    blocks[label]=(parse_params(m[2]),[])
   else:
    need(line.startswith("  ") and blocks,"instruction within block")
    blocks[label][1].append(line.strip())
  need(head[5] in blocks,"entry exists")
  need([t for _,t in blocks[head[5]][0]]==signatures[name][0],"entry typed parameters")
  local_counts=collections.Counter(blocks=len(blocks))
  for label,(params,stmts) in blocks.items():
   env=dict(params);need(len(env)==len(params),"unique block parameters")
   need(stmts,"nonempty block")
   def types(args):
    need(all(a in env for a in args),"defined operands "+name+":"+label+" "+str(args))
    return [env[a] for a in args]
   for line in stmts[:-1]:
    m=re.fullmatch(r"(?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?",line)
    need(m is not None,"SSA instruction syntax: "+line)
    dest,result,discard,op,argtext,attrs=m.groups()
    args=argtext.split(",") if argtext else []
    ts=types(args);attr=json.loads(attrs) if attrs else {}
    declared="unit" if discard else result
    if dest:need(dest not in env,"SSA definition unique in block")
    local_counts["unit_discards" if discard else "value_instructions"]+=1
    operation_counts[op]+=1
    if op=="const":
     need(not args and set(attr)=={"value"},"constant form")
     v=attr["value"]
     if declared=="bool":need(type(v) is bool,"bool constant")
     else:need(declared in INTS and type(v) is int and 0<=v<(1<<INTS[declared]),"integer literal width")
    elif op=="call":
     need(set(attr)=={"function"} and attr["function"] in signatures,"declared call target")
     target=attr["function"];sig=signatures[target]
     need(ts==sig[0] and declared==sig[1],"typed call "+name+" -> "+target)
     need(sig[2]<=signatures[name][2],"callee effects in caller declaration")
     local_counts["calls"]+=1;full_calls.append((name,label,target))
     if target in imports:external_calls[target]+=1
    elif op.startswith("compare."):
     need(op in {"compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge"}
          and len(ts)==2 and ts[0]==ts[1] and declared=="bool","comparison types")
    elif op in {"bool.and","bool.or"}:need(ts==["bool","bool"] and declared=="bool","boolean binary")
    elif op=="bool.not":need(ts==["bool"] and declared=="bool","boolean negate")
    elif op in {"bit.and","bit.or","bit.xor","int.add.wrap","int.sub.wrap","int.mul.wrap",
               "int.shl.checked","int.shr.checked"}:
     need(len(ts)==2 and ts[0]==ts[1]==declared and declared in INTS,"integer operation types")
    elif op=="int.cast":need(len(ts)==1 and ts[0] in INTS and declared in INTS
                            and attr=={"mode":"wrap"},"explicit integral cast")
    elif op=="select":need(len(ts)==3 and ts[0]=="bool" and ts[1]==ts[2]==declared,"select types")
    elif op=="buffer.len":need(len(ts)==1 and ts[0] in VIEWT and declared=="usize","buffer length")
    elif op=="buffer.load":need(len(ts)==2 and ts[0] in VIEWT and ts[1]=="usize" and declared=="u8","byte load")
    elif op=="buffer.store":need(ts==["mutbuf","usize","u8"] and declared=="unit","byte store")
    elif op=="borrow.read":need(ts==["mutbuf"] and declared=="readbuf","read borrow")
    elif op=="borrow.read_range":need(len(ts)==3 and ts[0] in VIEWT and ts[1:]==["usize","usize"]
                                    and declared=="readbuf","readonly slice")
    elif op=="borrow.mut_range":need(ts==["mutbuf","usize","usize"] and declared=="mutbuf","mutable slice")
    elif op=="loan.end":need(len(ts)==1 and ts[0] in VIEWT and declared=="unit","loan end")
    else:raise ValueError("unreviewed operator "+op)
    if op=="buffer.store":local_counts["buffer_stores"]+=1
    if dest:env[dest]=declared
   tail=stmts[-1]
   m=re.fullmatch(r"ret\(([^)]*)\)",tail)
   if m:
    need(types(m[1].split(",") if m[1] else [])==[signatures[name][1]],"full typed return")
    continue
   m=re.fullmatch(r"jump (\w+)\(([^)]*)\)",tail)
   if m:edges=[(m[1],m[2])]
   else:
    m=re.fullmatch(r"branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)",tail)
    need(m is not None and types([m[1]])==["bool"],"boolean branch")
    edges=[(m[2],m[3]),(m[4],m[5])]
   for target,argtext in edges:
    need(target in blocks,"declared target block")
    args=argtext.split(",") if argtext else []
    need(types(args)==[t for _,t in blocks[target][0]],"typed CFG edge "+name+":"+label+" -> "+target)
    local_counts["edges"]+=1
  counters.update(local_counts)
  per_fn[name]=dict(identity=identity(body),counts=dict(local_counts),
                    effects=sorted(signatures[name][2]),parameters=signatures[name][0],result=signatures[name][1])
 counters["external_call_sites"]=sum(external_calls.values())
 return dict(signatures=signatures,bodies=bodies,exports=exports,imports=imports,
             counts=dict(counters),operations=dict(operation_counts),
             external_calls=dict(external_calls),functions=per_fn,calls=full_calls)

def consts(body):
 return {m[1]:json.loads(m[2])["value"] for m in re.finditer(rb"(?m)^  (\w+):\w+ = const\(\) (\{.*\})$",body)}

def main():
 manifest_raw=(ROOT/"source-delivery-manifest.json").read_bytes()
 need(identity(manifest_raw)["git_blob"]==MANIFEST,"exact source delivery manifest")
 manifest=json.loads(manifest_raw);files={};observed={}
 for row in manifest["files"]:
  p=Path(row["local_path"]);need(p.is_file() and not p.is_symlink(),"regular candidate")
  raw=p.read_bytes();need(identity(raw)=={k:row[k] for k in ("bytes","sha256","git_blob")},"candidate identity")
  need(len(raw.decode())==row["characters"],"candidate UTF8 character count")
  files[row["repo_path"]]=raw;observed[str(p)]=identity(raw)
 need(len(files)==14,"complete 14 delivered paths")
 author=files[AUTHOR];tree=ast.parse(author)
 assigns={n.targets[0].id:n.value for n in tree.body if isinstance(n,ast.Assign)
          and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)}
 pins=ast.literal_eval(assigns["PINS"])
 need(len(pins)==23 and json.loads((ROOT/"input-manifest.json").read_bytes())==pins,"exact 23 pins")
 inputs={}
 for name,pin in pins.items():
  p=ROOT/"inputs"/name;raw=p.read_bytes()
  need(identity(raw)==pin and not p.is_symlink(),"pinned input "+name)
  inputs[name]=raw;observed[str(p)]=identity(raw)
 ordinary=program(files[ORDINARY]);vm=program(files[VM])
 old_raw=inputs["src/disk_init_shared_vm_frame.hepta"];old=program(old_raw)
 payload=funcs(inputs["src/disk_init_mm_policy_payload.hepta"])
 scalar=funcs(inputs["src/linux_brk_preflight.hepta"])
 abi=json.loads(files[ABI]);vabi=json.loads(files[VMABI]);proof=json.loads(files[PROOF])
 for pth,j,p in [(ORDINARY,abi,ordinary),(VM,vabi,vm)]:
  need(j["source_sha256"]==identity(files[pth])["sha256"],"ABI whole source")
  for k,v in j["source_counts"].items():
   if k=="source_export_order":need(v==p["exports"],"source export order")
   elif k=="source_import_order":need(v==p["imports"],"source import order")
   else:need(p["counts"].get(k,0)==v,"source count "+pth+" "+k)
  need(proof["sources"][pth]==identity(files[pth]),"proof source identity")
 need(proof["abis"][ABI]==identity(files[ABI]) and proof["abis"][VMABI]==identity(files[VMABI]),"proof ABI identities")
 names=ast.literal_eval(assigns["COPY_NAMES"])
 need(names==("mm_policy_observations_validate","mm_policy_payload_format_validate",
      "mm_policy_read_word","mm_policy_brk_valid_state","brk_read_word"),"five exact payload helpers")
 for name in names:
  need(ordinary["bodies"][name]==payload[name]==vm["bodies"][name],"whole retained payload helper")
  need(abi["retained_function_bodies"][name]==identity(payload[name]),"retained helper receipt")
 need(ordinary["bodies"]["native_linux_brk_preflight"]==scalar["native_linux_brk_preflight"]
      ==vm["bodies"]["native_linux_brk_preflight"],"whole retained raw minimum/data limit relation")
 need(abi["retained_function_bodies"]["native_linux_brk_preflight"]==identity(scalar["native_linux_brk_preflight"]),
      "retained scalar receipt")
 need(ordinary["bodies"]["native_disk_init_brk_data_admission"]==ast.literal_eval(assigns["ENTRY"]).encode(),
      "author public entry literal")
 route=vm["bodies"]["native_disk_init_brk_data_syscall"]
 need(route==ast.literal_eval(assigns["ROUTE_BODY"]).encode(),"author route literal")
 for name,body in old["bodies"].items():
  need(vm["bodies"][name]==body,"all old VM bodies retained")
  need(vabi["retained_original_functions"][name]==identity(body),"old body receipt")
 for name,body in ordinary["bodies"].items():need(vm["bodies"][name]==body,"ordinary inserted verbatim")
 need(len(old["bodies"])==71 and len(vm["bodies"])==81,"complete composition body counts")
 old_lines=old_raw.splitlines(keepends=True)
 route_name=b"native_disk_init_brk_data_syscall"
 new_header=old_lines[1][:-2]+b","+route_name+b")\n"
 prefix=old_lines[0]+new_header+b"".join(old_lines[2:])
 extra=files[ORDINARY].split(b"\n",2)[2]
 need(files[VM]==prefix+extra+route,"entire composed source equals old header append and exact extra")
 need(prefix.replace(new_header,old_lines[1],1)==old_raw,"entire inverse original source")
 need(vm["imports"]==old["imports"] and vm["external_calls"]==old["external_calls"]
      and sum(vm["external_calls"].values())==19,"all eleven original signatures/call sites")
 for n in old["imports"]:need(vm["signatures"][n]==old["signatures"][n],"unchanged imported signature")
 need(ordinary["imports"]==[] and ordinary["counts"].get("buffer_stores",0)==0,"ordinary zero imports/stores")
 need(ordinary["signatures"]["native_disk_init_brk_data_admission"]==(["readbuf","readbuf"],"u32",{"read","trap"}),
      "closed ordinary public signature")
 need(vm["signatures"]["native_disk_init_brk_data_syscall"]==(["readbuf","mutbuf"],"u64",{"privilege","read","write","trap"}),
      "new route full-u64 public signature")
 # Independently bind literal access sites to the existing payload/context ABIs.
 pc=consts(ordinary["bodies"]["brk_data_context_profile"])
 expected_profile=[(0,int.from_bytes(b"HKVMC002","little")),(8,2),(184,752),(192,8736),
  (200,16928),(208,2048),(216,24576),(224,0x40008000),(232,0x40048000),
  (240,5184),(248,0),(256,int.from_bytes(b"HKVMR002","little")),(264,2),(376,0)]
 need([(pc[("profile_at_"+str(i)).encode()],pc[("profile_expected_"+str(i)).encode()])
       for i in range(14)]==expected_profile==[tuple(x) for x in abi["context_profile_words"]],"exact v2 marker words")
 bc=consts(ordinary["bodies"]["brk_data_payload_bound"])
 expected_pairs=[(144,360),(152,272),(152,8208),(160,8752),(168,280)]
 need([(bc[("tuple_policy_at_"+str(i)).encode()],bc[("tuple_context_at_"+str(i)).encode()])
       for i in range(5)]==expected_pairs==[tuple(x) for x in abi["policy_context_word_bindings"]],
      "full-width mapping epoch/book/parity projections")
 need((bc[b"policy_base"],bc[b"context_base"],bc[b"state_bytes"],bc[b"word_bytes"])
      ==(48,752,64,8),"complete 64-byte state loop")
 need((bc[b"tuple_current_at"],bc[b"tuple_start_at"],bc[b"tuple_live_at"],
       bc[b"page_tail"],bc[b"page_shift"])==(80,32,368,4095,12),"heap-live formula and units")
 ec=consts(ordinary["bodies"]["native_disk_init_brk_data_admission"])
 need({k:ec[k.encode()] for k in ["requested_at","minimum_at","start_brk_at","end_data_at","start_data_at","soft_at"]}
      ==dict(requested_at=400,minimum_at=72,start_brk_at=32,end_data_at=24,start_data_at=16,soft_at=112),
      "raw input offsets; no memory-end/ceiling substitution")
 need(b"admitted:u64 = call(requested,minimum,start_brk,end_data,start_data,soft)" in extra
      and b"allowed:bool = compare.eq(admitted,numeric_one)" in extra and ec[b"numeric_one"]==1,
      "full-u64 predicate result matched exactly")
 need(b"buffer.store(" not in route and b"int.cast(" not in route,"no new route stores or truncation")
 need(route.count(b'{"function":"native_disk_init_brk_syscall"}')==1
      and b"branch admission_ok invoke(admission_system) classify(admission_system,admission_status)" in route,
      "sole original provider site behind exact zero status")
 need(b"_ = loan.end(context_view)\n  admission_zero:u32 = const()" in route,
      "read-only admission loan ends before parent or mutable access")
 need(b'current_offset:u64 = const() {"value":784}' in route and
      b'current_break:u64 = call(original_system,current_offset) {"function":"ac_work_read"}\n  ret(current_break)' in route,
      "refusal returns unchanged full-u64 current break")
 need(b"ret(provider_result)" in route,"full original provider result")
 rc=consts(route)
 need([rc[k] for k in [b"system_size",b"pool_offset",b"pool_size",b"claim_offset",b"claim_size",b"owner_offset",b"owner_size"]]
      ==[65600,40960,12288,53312,12288,0,40960],"exact disjoint original root slices")
 need(rc[b"invalid_result"]==(1<<64)-22 and rc[b"untrusted_result"]==(1<<64)-5
      and rc[b"enosys_result"]==(1<<64)-38,"full-width transport errno values")
 need(old["bodies"]["ac_work_read"].count(b"buffer.store(")==0,"refusal helper readonly")
 contract=json.loads(inputs["compatibility/disk-init-shared-vm-coordinator-contract.json"])["context"]
 need(contract["brk_state"]==[752,64] and contract["global_epoch"]==360 and
      contract["anonymous_generation"]==272 and contract["anonymous_active"]==280 and
      contract["anonymous_book"]==[8192,544] and contract["heap_book"]==[8736,544] and
      contract["heap_live"]==368,"bindings agree with original coordinator contract")
 payload_abi=json.loads(inputs["compatibility/disk-init-mm-policy-payload-abi.json"])
 pfields={f["name"]:f["offset"] for f in payload_abi["payload"]["fields"]}
 need(all(pfields[n]==v for n,v in {"elf.start_data":16,"elf.end_data":24,"elf.start_brk":32,
   "brk.minimum_break":72,"brk.current_break":80,"brk.absolute_address_ceiling":88,
   "data_soft":112,"mapping_epoch":144,"anonymous_generation":152,
   "heap_generation":160,"anonymous_active":168}.items()),"same payload field lineage")
 md=vabi["metadata"];need(md["records"]==17 and md["expected_metadata_bytes"]==32+17*320,"predicted metadata extent")
 for n in vm["exports"]+vm["imports"]:
  table=md["exports"] if n in vm["exports"] else md["imports"];sig=vm["signatures"][n]
  need(table[n]["parameters"]==[TYPECODES[x] for x in sig[0]] and
       table[n]["result"]==TYPECODES[sig[1]] and table[n]["effects"]==sum(EFFECTCODES[x] for x in sig[2]),
       "predicted exact metadata signature")
  need(table[n]["call_sites"]==(vm["external_calls"].get(n,0) if n in vm["imports"] else 0),"metadata external call count")
 need(abi["runtime_activation"] is False and abi["active_old_route_still_bypasses_this_check"] is True
      and abi["current_context_fully_authenticated"] is False and abi["mlock_check_performed"] is False,
      "explicit inactive/non-authoritative scope")
 need(vabi["active_original_entries_changed"] is False and vabi["actual_boot_callback_currenttask_limit_binding"] is False
      and vabi["mlock_and_later_Linux_checks_completed"] is False,"original route and later checks remain open")
 need(proof["source_model_calls_by_author"]==0 and proof["native_compiler_calls"]==0 and
      proof["linker_calls"]==0 and proof["native_entries"]==0,"source authorship scope")
 imports=[x.name for n in ast.walk(tree) if isinstance(n,ast.Import) for x in n.names]
 need(not set(imports)&{"subprocess","ctypes","importlib"},"no author native/process loader")
 calls=[ast.unparse(n.func) for n in ast.walk(tree) if isinstance(n,ast.Call)]
 need("model.parse_program" in calls and not any(x in calls for x in ["model.invoke","model.run","model.execute"]),
      "author parser call only; no HIA interpreter invocation")
 need(author.count(b"exec(compile(raw, module.__file__, 'exec'), module.__dict__)")==1
      and b"need(identity(raw) == PINS['tools/check_mm_policy_source_model.py']" in author,
      "author parser loaded from same pinned source bytes")
 for label in ["author-write","author-check"]:
  receipt=files["validation/brk-data-admission-source-8180/"+label+"-receipt.json"]
  j=json.loads(receipt)
  need(j["status"]=="PASS" and j["author"]==identity(author) and j["inputs"]==pins,"original author receipt")
  for pth,pin in j["outputs"].items():need(identity(files[pth])==pin,"author output receipt")
  need(files["validation/brk-data-admission-source-8180/"+label+".stdout"]==receipt
       and files["validation/brk-data-admission-source-8180/"+label+".stderr"]==b"","raw original author streams")
 # Full immutable data reread after all parsing and field/CFG checks.
 for path,pin in observed.items():need(identity(Path(path).read_bytes())==pin,"final byte reread")
 need((ROOT/"source-delivery-manifest.json").read_bytes()==manifest_raw,"final original manifest")
 report=dict(schema="heptakernel.brk-data-admission-independent-static-review.v1",
  status="STATIC_SOURCE_REVIEW_PASS",reviewer="/root/runtime_gap_review",blocking_findings=[],
  source_manifest=identity(manifest_raw),files_and_inputs=dict(sorted(observed.items())),
  delivered_paths=14,pinned_inputs=23,
  ordinary=dict(source=identity(files[ORDINARY]),typed_counts=ordinary["counts"],operations=ordinary["operations"],
   all_calls_and_CFG_edges_type_checked=True,read_only_all_paths=True,retained_functions=abi["retained_function_bodies"]),
  composed=dict(source=identity(files[VM]),typed_counts=vm["counts"],operations=vm["operations"],
   all_calls_and_CFG_edges_type_checked=True,retained_original_functions=71,entire_original_source_inverse=True,
   external_call_counts=vm["external_calls"],new_wrapper=identity(route),metadata_expected_not_observed=md),
  function_type_and_byte_inventory=vm["functions"],
  reasoning=[
   "The exact retained six-u64 body refuses new<minimum first, then compares raw modulo-2^64 heap+file-backed-data bytes against the finite soft limit; MAX is infinity.",
   "No requested break is PAGE_ALIGNed and no same-page/shrink shortcut precedes the scalar relation. Heap-live rounding affects only a bounded metadata projection, not the requested break.",
   "All eight words of policy brk64 match context752; mapping epoch, both copies of anonymous generation, heap generation, active parity and derived live count match the original coordinator ABI.",
   "The original payload validator implies start_brk=0x40008000 and current in [start_brk,0x40048000]; span+4095 <=266239, so the heap-live projection cannot wrap, and its shift is 12.",
   "Status0 alone reaches the original local brk provider once after the readonly context loan ends. Status1 reads current at784 and returns u64 without stores or provider calls.",
   "The new provider argument ranges are the original [0,40960),[40960,53248),[53312,65600); all loans end before full-u64 result return.",
   "All old71 functions, eleven imports, nineteen external call sites and the old bypassing brk export are retained exactly. No active selection is changed.",
   "Payload/context equality proves consistency only. Real current-MM identity, limit freshness, locks, owner authority, mlock checks, VMA checks and runtime activation remain explicit obligations."],
  linux_basis=proof["linux_basis"],all_final_bytes_reread=True,
  executions_by_reviewer=dict(author=0,checker=0,source_model=0,compiler=0,linker=0,
   subject=0,provider=0,native_library=0,prelink=0,guest=0,privileged=0,refs_updated=0),
  scope="Source/AST/data review of inactive candidate only; neither model nor native qualification.",
  full_linux_acceptance="HOLD",review_script=identity(Path(__file__).read_bytes()))
 OUT.mkdir(parents=True,exist_ok=True);p=OUT/"review.json"
 raw=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
 need(not p.exists(),"fresh independent receipt")
 try:
  with p.open("xb") as f:f.write(raw)
  need(p.read_bytes()==raw,"review receipt complete self-read")
 except BaseException:
  p.unlink(missing_ok=True);raise
 print(json.dumps(dict(status=report["status"],review=identity(raw),ordinary=ordinary["counts"],
      composed=vm["counts"],new_native_calls=0,new_model_calls=0),sort_keys=True))

if __name__=="__main__":main()

