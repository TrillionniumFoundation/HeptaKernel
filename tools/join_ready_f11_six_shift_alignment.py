# SPDX-License-Identifier: MIT
"""Fixed saved f11 shift/alignment joins; never import a producer or target."""
import copy, hashlib, json, os, re, resource, stat, sys, traceback
from pathlib import Path
BASE=Path("/tmp/heptakernel-8180-f11-shift-alignment-root-01")
OUT=BASE/"data-01"
MAX_FILE=4194304
MAX_TOTAL=8388608
PINS=json.loads(r'''{
  "baseline": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/c225-decoder-source.py.txt",
    "bytes": 65405,
    "git_blob": "c225159382f26028c93b974d06a973c92960ded1",
    "sha256": "57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d"
  },
  "disassembly": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/disassembly.stdout",
    "bytes": 656037,
    "git_blob": "7ff647b8a6260fb63f47725ada246aca29d72e99",
    "sha256": "d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-object.data",
    "bytes": 73120,
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd",
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469"
  },
  "source": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-source.hepta",
    "bytes": 85613,
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a",
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5"
  },
  "stack": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/stack-delta-report.json",
    "bytes": 108866,
    "git_blob": "c560f0bc36d1ed51f97310b8948f8129234fa485",
    "sha256": "8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160"
  },
  "decoder": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/f11-decoded-report.json",
    "bytes": 1119459,
    "sha256": "e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812",
    "git_blob": "8b58ec397e5e4be45fb1469dbef28a812cda8928"
  },
  "decoder_source": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode_ready_f11.py.txt",
    "bytes": 60763,
    "sha256": "9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d",
    "git_blob": "c7ef7a67c520923963621590a006937a3cc18cc8"
  },
  "decoder_execution": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/original-execution.json",
    "bytes": 14889,
    "sha256": "e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9",
    "git_blob": "57153152d32e6a99458e7fcafa4c3374e9b594d4"
  },
  "decoder_stdout": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stdout",
    "bytes": 1272,
    "sha256": "5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619",
    "git_blob": "7248325cbfdb0c50bc14f39eef848fbc23e74f0f"
  },
  "decoder_stderr": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/decode-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "decoder_launch": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/inputs/frozen-launch.json",
    "bytes": 4364,
    "sha256": "d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393",
    "git_blob": "7b8b657939fd55a530e25f804f5013dd1cfdd96c"
  },
  "checker": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/prove-f11-pre-atomic.mjs",
    "bytes": 67486,
    "sha256": "8d9d06ed40a1ebd85445ff5f90c86a36c6b8723802d8b3e03c2508e73d8196e5",
    "git_blob": "a1531e972ab0fa6f0988d27d7d0bdbf05bc0114e"
  },
  "self": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/observe-f11-pre-atomic.mjs",
    "bytes": 20603,
    "sha256": "ccf95ac925b5b5eb41e90e042e17a2babce59970350ab3747780a478e91157eb",
    "git_blob": "f87aab4b9f74418a9e454ba0918089e3ce235335"
  },
  "proof": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/data-01/f11-pre-atomic-proof-result.json",
    "bytes": 3625689,
    "sha256": "9d42000d22bed4373a7e809fa532bb8c16dee02e5c9374f7b453b7c6395b9a6b",
    "git_blob": "f6cceff6c0b0b3e297f76bd9ae3822159711224e"
  },
  "proof_execution": {
    "path": "/tmp/heptakernel-8180-f11-shift-alignment-root-01/inputs/original-pre-execution.json",
    "bytes": 27552,
    "sha256": "cfcf47e4f4df16359520c551a57566af07ed0ffc6a1c590f0566b6e8f6669937",
    "git_blob": "080627bf5be6805b490a1a72c47d03c50933f48d"
  },
  "proof_recipe": {
    "path": "/tmp/heptakernel-8180-f11-shift-alignment-root-01/inputs/original-pre-recipe.json",
    "bytes": 6439,
    "sha256": "1d9475297b6455c4c36de34326aca468fafb9586bcf5c292bc9553b0c6a3d4c3",
    "git_blob": "bdb01835a3820caac8ae4884da12adb243fbac22"
  },
  "proof_stdout": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/proof-01.stdout",
    "bytes": 486,
    "sha256": "eaef0aacdf9eb59811c125846fd573dd969672ebcff8b2d2e564db94b9f9c055",
    "git_blob": "f3085ed854160672a846a996422d63615ab6eb55"
  },
  "proof_stderr": {
    "path": "/tmp/heptakernel-8180-f11-pre-atomic-proof-r-01/proof-01.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "paper": {
    "path": "/tmp/heptakernel-8180-f11-shift-alignment-root-01/inputs/source-shift-and-alignment-argument.json",
    "bytes": 5800,
    "sha256": "82ad9e54f0a0bae4dc3238ecc56651f384ae1979fe3d5f1282baa7393fe961be",
    "git_blob": "381b1f768ada8385f34c94ab25eb6d4112c42a9c"
  }
}''')

READS={}
SCOPE={"saved_data_join_only":True,"author_proof_calls":0,"old_decoder_calls":0,"compiler_calls":0,"target_calls":0,"CPU_emulation":0,"guest_calls":0,"ref_updates":0,"physical_mapping_or_alias_qualified":False,"atomic_or_fence_effects_qualified":False,"IRQ_or_SMP_qualified":False,"full_caller_or_kernel_qualified":False}
STATUS="F11_SIX_SHIFT_AND_ALIGNMENT_EXCLUSIONS_JOINED_UNDER_UNCHANGED_PREMISES"
def need(ok,why):
 if not ok:raise ValueError(why)
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode("ascii")+b"\0"+b).hexdigest()}
def trio(x):
 return {k:x[k] for k in ("bytes","sha256","git_blob")}
def stamp(s):
 return {k:str(getattr(s,k)) for k in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns","st_nlink")}
def whole(path,pin=None):
 p=Path(path);need(p.is_absolute() and str(p)==os.path.normpath(str(p)),"normalized absolute input")
 for parent in reversed((p,)+tuple(p.parents)):need(not stat.S_ISLNK(os.lstat(parent).st_mode),"no symlink input")
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  a=os.fstat(fd)
  need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and stat.S_IMODE(a.st_mode)==0o600 and 0<=a.st_size<=MAX_FILE,"bounded private regular data")
  b=bytearray()
  while len(b)<=a.st_size:
   v=os.read(fd,min(65536,a.st_size+1-len(b)))
   if not v:break
   b.extend(v)
  z=os.fstat(fd)
 finally:os.close(fd)
 b=bytes(b);need(stamp(a)==stamp(z)==stamp(os.lstat(p)) and len(b)==a.st_size,"stable complete input")
 receipt={"path":str(p),**identity(b),"stat":stamp(a)}
 if pin is not None:need(identity(b)==trio(pin),"complete identity: "+str(p))
 old=READS.get(str(p))
 if old is not None:need(b==old[0] and receipt==old[1],"unchanged full read")
 else:READS[str(p)]=(b,receipt)
 return b,receipt

def pairs(items):
 d={}
 for k,v in items:need(k not in d,"duplicate JSON key");d[k]=v
 return d
def nonfinite(v):raise ValueError("nonfinite JSON")
def parse(b):return json.loads(b,object_pairs_hook=pairs,parse_float=str,parse_constant=nonfinite)
def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"))
def one(xs,pred,label):
 z=[x for x in xs if pred(x)];need(len(z)==1,label);return z[0]
def c(n):return {"k":"const","v":str(n),"b":n.bit_length()}
def var(n):return {"k":"var","name":n,"b":64}
def expr(k,*a,b=1):return {"k":k,"a":list(a),"b":b}
def atoms(conditions):
 out=[]
 def add(v):
  if v.get("k")=="bool_and":
   need(len(v["a"])==2,"binary positive conjunction")
   for x in v["a"]:add(x)
  else:out.append(v)
 for v in conditions:add(v)
 return out
def substitute(v,bindings):
 if isinstance(v,list):return [substitute(x,bindings) for x in v]
 if not isinstance(v,dict):return v
 if v.get("k")=="var" and v["name"] in bindings:return bindings[v["name"]]
 return {k:substitute(x,bindings) for k,x in v.items()}
def encoded(v):return (json.dumps(v,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
def newfile(name,b):
 need(len(b)<=2097152,"bounded output")
 p=OUT/name;fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  i=0
  while i<len(b):
   n=os.write(fd,b[i:]);need(n>0,"complete output write");i+=n
  os.fsync(fd)
 finally:os.close(fd)
 back,r=whole(p,identity(b));need(back==b,"full new output readback");return trio(r)
def bind_original(raw,r,o,q):
 need(o["schema"]=="heptakernel.ready-f11-pre-atomic-original-execution.v1","fixed original schema")
 t=o["original_terminal"]
 need(t["chunk_id"]=="95fb61" and t["exit_code"]==0 and "session_id" not in t and o["session"] is None and o["original_initial"]==t and o["unique_new_f11_proof_invocations"]==1,"one first actual preproof")
 need(o["invocation"]==q["invocation"] and o["failure_marker_absent_after_terminal"] is True and o["complete_postreads_equal"] is True,"original launch/completion")
 for name,role in (("checker","checker"),("observer","self"),("recipe","proof_recipe"),("report","proof")):
  need(trio(o[name])==identity(raw[role]),"original whole identity "+name)
 for s in ("stdout","stderr"):
  need(o[s]["text"].encode()==raw["proof_"+s] and trio(o[s])==identity(raw["proof_"+s]),"complete original stream")
 need(raw["proof_stderr"]==b"","empty complete original stderr")
 x=parse(raw["proof_stdout"])
 need(x["output"]==identity(raw["proof"]) and x["status"]==r["status"]=="CONDITIONAL_FIXED_F11_PRE_ATOMIC_REFINEMENT_PASS","original full result")
 need(x["full_instructions"]==334 and x["transferred_instructions"]==306 and x["CFG_edges"]==316 and x["atomic_transferred"] is False and x["complete_postreads_equal"] is True,"original counts and completion")
 pins={**q["fixed_inputs"],"self":q["observer"]};receipts=o["complete_input_and_self_receipts"]
 need(len(pins)==13 and set(pins)==set(receipts)==set(r["observer"]["inputs"]),"thirteen original roles")
 for role,p in pins.items():
  need(trio(p)==identity(raw[role])==trio(receipts[role])==trio(r["observer"]["inputs"][role]),"whole original input "+role)
  need(receipts[role]["complete_postread_equal"] is True and r["observer"]["inputs"][role]["complete_postread_equal"] is True,"complete original postread")
 need(r["observer"]["complete_postreads_equal"] is True and r["observer"]["selected_decoded_edges_match_preinstruction_cut"] is True,"original whole graph and inputs")
 need(r["all_source_traps_unreachable_claimed"] is False and r["atomic_memory_or_fence_effects_qualified"] is False and r["target_pointer_mapping_or_permission_assumed_from_numeric_guard"] is False,"unchanged original scope")
 need(len(r["preconditions"])==11 and r["complete_activation_memory"]["covered_span"]==[-1712,16] and r["no_source_or_machine_CALL"] is True,"eleven strong premises and whole frame")
 return {"original_terminal":t,"thirteen_original_whole_inputs_joined":True,"author_invocations_in_this_join":0}

SPECS=[
 ("decode","g","shift",18934,18938,18940,18942,(32,32)),
 ("decode","upper","n",18990,18994,18996,18998,(1,32)),
 ("decode","depbit","dep",19056,19060,19062,19064,(0,31)),
 ("decode","selbit","sel",19088,19092,19094,19096,(0,31)),
 ("compensate","afterhigh","sh",19685,19689,19691,19693,(32,32)),
 ("compensate","rollbackhigh","sh",19717,19721,19723,19725,(32,32))]
def bind_source_and_raw(raw,r,decoder,paper):
 source=raw["source"];need(source.count(b"\nfn f11(")==1 and source.find(b"fn f11(")==22640,"unique whole f11")
 end=source.index(b"\nend\n",22640)+5;fun=source[22640:end]
 need(len(fun)==2657 and identity(fun)==trio(paper["function"]) and paper["function"]["offset"]==22640,"whole source function")
 need(identity(fun)==trio(r["observer"]["complete_source_function_identity"]),"pre whole source function")
 declared=[];source_ops={};current=None
 for line in fun.decode("ascii").splitlines():
  m=re.fullmatch(r"block ([A-Za-z0-9_]+)\((.*)\)",line)
  if m:
   current=m.group(1)
   for p in m.group(2).split(",") if m.group(2) else []:
    need(re.fullmatch(r"[A-Za-z0-9_]+:(u64|bool)",p),"typed block parameter");declared.append(p.split(":")[0])
   continue
  m=re.fullmatch(r"  ([A-Za-z0-9_]+):(u64|bool) = (.*)",line)
  if m:declared.append(m.group(1));source_ops[(current,m.group(1))]=line
 need(len(declared)==len(set(declared))==70,"seventy unique typed slots")
 slots={name:-32-16*i for i,name in enumerate(declared)}
 for b in r["blocks"]:
  for op in b["source_operations"]:need(source_ops[(b["name"],op["name"])]==op["raw"],"saved operation is exact source line")
 obj=raw["object"];need(obj[:6]==b"\x7fELF\x02\x01" and len(obj)==73120,"fixed object as data")
 text=obj[64:64+72470];need(identity(text)==trio(decoder["text_section"]),"complete fixed text")
 need(identity(text[18083:20002])==trio(decoder["interval"]["identity"]) and decoder["instruction_count"]==334,"full f11 bytes")
 by={};cursor=18083
 for row in decoder["instructions"]:
  a,n=row["text_offset"],row["size"]
  need(a==cursor and a not in by and 1<=n<=15 and row["next_offset"]==a+n,"complete nonoverlapping rows")
  need(bytes.fromhex(row["raw_hex"])==text[a:a+n],"whole row equals object")
  by[a]=row;cursor+=n
 need(cursor==20002 and len(by)==334,"full function raw partition")
 need(len(paper["six_checked_shifts"])==6,"six written ranges")
 for (block,result,count,cmp,jb,trap,shift,bounds),p in zip(SPECS,paper["six_checked_shifts"]):
  need((p["block"],p["result"],p["range"])==(block,result,list(bounds)),"fixed written range crosswalk")
 return fun,slots,by

def guard_rows(spec,slots,rows):
 block,result,count,cmp,jb,trap,shift,bounds=spec
 expect=[(cmp-7,"mov","488b8d"+slots[count].to_bytes(4,"little",signed=True).hex()),(cmp,"cmp","4883f940"),(jb,"jb","7202"),(trap,"ud2","0f0b"),(shift,"shr" if result in ("g","upper") else "shl","48d3e8" if result in ("g","upper") else "48d3e0"),(shift+3,"mov","488985"+slots[result].to_bytes(4,"little",signed=True).hex())]
 selected=[]
 for at,mnemonic,h in expect:
  row=rows[at];need(row["raw_hex"]==h and row["mnemonic"]==mnemonic and row["size"]==len(h)//2,"independent guard raw shape");selected.append(row)
 need(rows[jb]["control"]["target"]==shift and rows[jb]["control"]["fallthrough"]==trap,"both guard branch targets")
 need(rows[trap]["control"]["kind"]=="trap" and rows[trap]["control"]["trap"]=="#UD","trap stays explicit")
 ops=rows[cmp-7]["operands"];need(ops[0]["name"]=="rcx" and ops[0]["width"]==64 and ops[1]["base"]=="rbp" and ops[1]["displacement"]==slots[count] and ops[1]["width"]==64,"whole count operand")
 need(rows[cmp]["operands"][0]["name"]=="rcx" and rows[cmp]["operands"][1]["effective_value"]==64 and rows[cmp]["operands"][1]["encoded_width"]==8,"unsigned full count comparison")
 need(rows[shift]["operands"][0]["name"]=="rax" and rows[shift]["operands"][0]["width"]==64 and rows[shift]["operands"][1]["name"]=="cl" and rows[shift]["operands"][1]["width"]==8,"64-bit shift and low-byte count")
 return selected
def local_guard(spec,b,slots,rows):
 name,result,count,cmp,jb,trap,shift,bounds=spec
 raw_rows=guard_rows(spec,slots,rows)
 operation=one(b["source_operations"],lambda x:x["name"]==result,"one source checked shift")
 need(operation["op"]==("int.shr.checked" if result in ("g","upper") else "int.shl.checked") and operation["args"][1]==count,"actual source count")
 count_value=c(32) if count in ("shift","sh") else var("f11."+name+"."+count)
 cf=c(1) if count_value==c(32) else expr("lt",count_value,c(64))
 source_index=one(list(enumerate(b["source_paths"])),lambda x:x[1]["kind"]=="trap" and x[1]["source_shift"]==result,"one source trap")[0]
 match=one(b["all_matches"],lambda x:x["source_path"]==source_index,"unique complete trap match")
 sp=b["source_paths"][source_index];mp=b["machine_paths"][match["machine_path"]]
 need(match["all_assignment_values_equal"] is True and match["all_edge_arguments_return_or_atomic_arguments_equal"] is True,"complete saved local equivalence")
 need(sp["condition"]==mp["condition"] and sp["assigned"]==mp["assigned"] and mp["trace"][-1]["offset"]==trap and mp["trace"][-1]["op"]=="ud2","matched exact trap")
 observations=[]

 for i,p in enumerate(b["machine_paths"]):
  trace={t["offset"]:t for t in p["trace"]}
  need(len(trace)==len(p["trace"]),"no duplicated saved step")
  if cmp not in trace:continue
  load,comparison,branch=(trace[a] for a in (cmp-7,cmp,jb))
  need(load["register_writes"]==[{"register":"rcx","operand_width":64,"value":count_value}],"full RCX count from saved trace")
  need(load["memory_reads"]==[{"address":{"k":"ptr","region":"frame","offset":slots[count]},"width":64,"value":count_value}],"exact count qword")
  need(comparison["flags_written"]["CF"]==cf and comparison["flags_source"]==cmp and branch["flags_read"]==[{"flag":"CF","value":cf,"writer":cmp}],"fresh complete CF writer/read")
  if shift in trace:
   step=trace[shift];need(step["checked_count_lemma"]["full_count"]==count_value and step["checked_count_lemma"]["guard"]==cf,"full count bound before CL mask")
   assigned=one(p["assigned"],lambda x:x["name"]==result,"one shifted result assignment")
   need(step["register_writes"]==[{"register":"rax","operand_width":64,"value":assigned["value"]}],"saved full shift result")
   writes=[w for t in p["trace"] for w in t["memory_writes"] if w["address"]=={"k":"ptr","region":"frame","offset":slots[result]}]
   need(writes==[{"address":{"k":"ptr","region":"frame","offset":slots[result]},"width":64,"value":assigned["value"]}],"full saved result qword")
  observations.append({"machine_path":i,"CF_writer":cmp,"CF_consumer":jb,"normal_shift_reached":shift in trace})
 need(observations,"all saved guard paths")
 return {"block":name,"result":result,"source_operation":operation,"source_path":source_index,"machine_path":match["machine_path"],"UD2":trap,"CMP":cmp,"JB":jb,"shift":shift,"count_cell":slots[count],"result_cell":slots[result],"full_RCX":count_value,"range":list(bounds),"local_trap_condition":sp["condition"],"saved_guard_paths":observations,"complete_raw_rows":raw_rows}
def discharge_variable(path,join):
 n,d,s=(var("f11.entry."+x) for x in ("count","depart","chosen"))
 bounds=[expr("not",expr("eq",n,c(0))),expr("le",n,c(32)),expr("lt",d,n),expr("lt",s,n)]
 available={canon(x) for x in atoms(path["condition"])}
 need(all(canon(x) in available for x in bounds),"all positive entry range conjuncts")
 binding=path["relations"][-1]["parameter_bindings"]
 need(binding["f11.decode.n"]==n and binding["f11.decode.dep"]==d and binding["f11.decode.sel"]==s,"full typed entry phi")
 value=substitute(join["full_RCX"],binding)
 expected={18996:n,19062:d,19094:s}[join["UD2"]]
 need(value==expected and canon(expr("not",expr("lt",value,c(64)))) in available,"exact entry bad-count predicate")
 need(path["source_and_machine_equal"] is True and path["atomic_operations"]==0 and path["callee_calls"]==0,"conditional pre-event trap")
 reason=("u64 count!=0 and count<=32 imply 1<=count<=32<64." if join["UD2"]==18996 else
         "The u64 index is >=0 and less than count<=32, so it is at most31<64.")
 return {"UD2":join["UD2"],"source_shift":path["source_shift"],"route":path["route"],"entry_count":value,"range":join["range"],"entry_range_facts":bounds,"complete_entry_condition":path["condition"],"last_parameter_bindings":binding,"integer_argument":reason,"unreachable_under_original_premises":True}

def alignment_join(r,slots,rows):
 b=one(r["blocks"],lambda x:x["name"]=="compensate","one compensate block")
 addr=var("f11.compensate.addr");entry_addr=var("f11.entry.slot")
 local=expr("eq",expr("and64",addr,c(7),b=3),c(0))
 global_eq=expr("eq",expr("and64",entry_addr,c(7),b=3),c(0))
 raw=[(19783,"488b95"+slots["addr"].to_bytes(4,"little",signed=True).hex()),(19790,"f6c207"),(19793,"7402"),(19795,"0f0b")]
 for at,code in raw:need(rows[at]["raw_hex"]==code and rows[at]["size"]==len(code)//2,"independent alignment raw window")
 need(slots["addr"]==-816 and rows[19793]["control"]["target"]==19797 and rows[19793]["control"]["fallthrough"]==19795,"exact alignment branch destinations")
 observations=[]
 for i,p in enumerate(b["machine_paths"]):
  ts={t["offset"]:t for t in p["trace"]}
  if 19790 not in ts:continue
  load,test,jump=(ts[x] for x in (19783,19790,19793))
  need(load["register_writes"]==[{"register":"rdx","operand_width":64,"value":addr}],"full actual address load")
  need(load["memory_reads"]==[{"address":{"k":"ptr","region":"frame","offset":-816},"width":64,"value":addr}],"full address qword")
  lemma=test["low8_alignment_lemma"]
  need(lemma["full_address"]==addr and lemma["mask"]==c(7) and lemma["masked"]==lemma["full_width_masked"]==expr("and64",addr,c(7),b=3),"low8/full-width exact mask identity")
  need(lemma["low_byte"]=={"k":"low","a":[addr],"b":8,"n":8},"exact low8 projection")
  need(test["flags_source"]==19790 and test["flags_written"]["ZF"]==local and jump["flags_read"]==[{"flag":"ZF","value":local,"writer":19790}],"fresh alignment ZF")
  observations.append({"machine_path":i,"kind":p["kind"],"test":19790,"branch":19793,"ZF":local})
 need(len(observations)==2,"one saved failing and one normal alignment path")
 extra=b["extra_architectural_paths"]
 need(len(extra)==1 and extra[0]["offset"]==19795 and extra[0]["condition"]==[c(0)] and extra[0]["required_entry_premise"]==local,"saved local alignment exclusion")
 event=one(r["entry_relation"]["entry_to_terminal_paths"],lambda x:x["kind"]=="atomic_boundary","one event route")
 bindings=event["relations"][-1]["parameter_bindings"]
 need(bindings["f11.compensate.addr"]==entry_addr and substitute(local,bindings)==global_eq,"full address preserved through phi")
 available={canon(x) for x in atoms(event["condition"])}
 for p in (global_eq,expr("not",expr("eq",entry_addr,c(0))),expr("lt",entry_addr,c(1<<47))):
  need(canon(p) in available,"original positive address guard")
 derived=r["entry_relation"]["derived_block_invariants"]
 need(len(derived)==1 and derived[0]["route"]==event["route"] and derived[0]["block"]=="compensate","exact derived invariant route")
 proof=one(derived[0]["proofs"],lambda x:x["local"]==local,"one complete alignment proof")
 need(proof["entry_expression"]==global_eq and proof["derivation"]["derived"]==global_eq and proof["derivation"]["rule"]=="positive_conjunct","bound source-derived invariant")
 route=proof["derivation"]["route"]
 need(isinstance(route,list) and route and type(route[0]) is int and 0<=route[0]<len(event["condition"]),"positive conjunct starts with entry condition index")
 cur=event["condition"][route[0]]
 need(cur==proof["derivation"]["condition"],"derivation root equals selected original entry condition")
 for i in route[1:]:
  need(cur["k"]=="bool_and" and type(i) is int and i in (0,1),"positive conjunct derivation")
  cur=cur["a"][i]
 need(cur==global_eq,"same positive original entry alignment conjunct")
 return {"UD2":19795,"not_a_source_checked_shift":True,"full_address":entry_addr,"local_mask_equality":local,
         "entry_mask_equality":global_eq,"actual_raw_rows":[rows[a] for a,h in raw],"saved_flag_paths":observations,
         "original_derived_invariant":derived[0],"independent_integer_identity":"Write any u64 a=256q+r with 0<=r<256. Since256 is divisible by8, low8(a)&7=r&7=a&7.",
         "numeric_qword_span":{"start_lower":8,"start_upper":str((1<<47)-8),"last_byte_upper":str((1<<47)-1),
           "argument":"Nonzero aligned a<2^47 implies8<=a<=2^47-8, so a+7<=2^47-1 without u64 wrap."},
         "physical_mapping_access_authority_alias_or_memory_type_proved":False}

def rejection(label,fn):
 try:fn()
 except (ValueError,KeyError,IndexError,StopIteration) as e:return {"name":label,"status":"REJECT","reason":str(e),"scope":"new synthetic saved-data metadata mutation"}
 raise ValueError("negative control accepted: "+label)
def remove_bound(value,bound):
 if value==bound:return c(1)
 if isinstance(value,list):return [remove_bound(x,bound) for x in value]
 if isinstance(value,dict):return {k:remove_bound(v,bound) for k,v in value.items()}
 return value
def review(raw):
 r,o,q,decoder,paper=(parse(raw[k]) for k in ("proof","proof_execution","proof_recipe","decoder","paper"))
 original=bind_original(raw,r,o,q);fun,slots,rows=bind_source_and_raw(raw,r,decoder,paper)
 blocks={b["name"]:b for b in r["blocks"]};need(set(blocks)=={"start","decode","compensate","invalid"},"four complete pre blocks")
 need(sum(op["op"] in ("int.shl.checked","int.shr.checked") for b in blocks.values() for op in b["source_operations"])==6,"exact six source shifts")
 joins=[local_guard(s,blocks[s[0]],slots,rows) for s in SPECS]
 paths=r["entry_relation"]["entry_to_terminal_paths"];traps=[p for p in paths if p["kind"]=="trap"]
 need(len(paths)==6 and len(traps)==3 and sum(p["kind"]=="ret" for p in paths)==2 and sum(p["kind"]=="atomic_boundary" for p in paths)==1,"complete unchanged six entry paths")
 need({p["machine_trap_offset"] for p in traps}=={18996,19062,19094},"all original variable traps")
 exclusions=[discharge_variable(p,one(joins,lambda j:j["UD2"]==p["machine_trap_offset"],"one variable guard")) for p in traps]
 constants=r["entry_relation"]["constant_excluded_paths"]
 need(len(constants)==3 and all(p["kind"]=="trap" and p["condition"]==[c(0)] for p in constants),"three original constant-false exclusions")
 need(sum(p["route"]==["start","decode"] for p in constants)==1 and sum(p["route"]==["start","decode","compensate"] for p in constants)==2,"decode plus two compensate constant shifts")
 for j in joins:
  if j["UD2"] in (18940,19691,19723):need(j["full_RCX"]==c(32) and j["local_trap_condition"]==[c(0)],"constant32 excludes saved trap")
 alignment=alignment_join(r,slots,rows)
 bad=copy.deepcopy(rows);bad[18994]["control"]["target"]+=1
 controls=[rejection("guard_branch_to_nonboundary",lambda:guard_rows(SPECS[1],slots,bad))]
 altered=copy.deepcopy(blocks["decode"])
 step=next(t for p in altered["machine_paths"] for t in p["trace"] if t["offset"]==18983)
 step["memory_reads"][0]["address"]["offset"]+=8
 controls.append(rejection("count_loaded_from_wrong_frame_cell",lambda:local_guard(SPECS[1],altered,slots,rows)))
 altered=copy.deepcopy(blocks["decode"])
 step=next(t for p in altered["machine_paths"] for t in p["trace"] if t["offset"]==18994)
 step["flags_read"][0]["writer"]=18934
 controls.append(rejection("guard_CF_writer_mismatch",lambda:local_guard(SPECS[1],altered,slots,rows)))
 path=copy.deepcopy(one(traps,lambda x:x["machine_trap_offset"]==18996,"count trap"))
 path["condition"]=remove_bound(path["condition"],expr("le",var("f11.entry.count"),c(32)))
 controls.append(rejection("entry_count_upper_bound_missing",lambda:discharge_variable(path,joins[1])))
 altered=copy.deepcopy(r);b=one(altered["blocks"],lambda x:x["name"]=="compensate","compensate mutant")
 step=next(t for p in b["machine_paths"] for t in p["trace"] if t["offset"]==19790)
 step["low8_alignment_lemma"]["low_byte"]["n"]=7
 controls.append(rejection("alignment_projection_wrong_width",lambda:alignment_join(altered,slots,rows)))
 return {"schema":"heptakernel.f11-six-shift-and-alignment-saved-join.v1","status":STATUS,
         "original":original,"function":identity(fun),"source_SSA_slots":70,
         "six_local_guard_joins":joins,"three_variable_entry_exclusions":exclusions,
         "three_constant_excluded_instances":constants,"separate_alignment":alignment,
         "all_nineteen_fixed_inputs":{k:identity(v) for k,v in raw.items()},
         "unchanged_eleven_preproof_preconditions":r["preconditions"],
         "original_trap_paths_preserved_in_input":True,
         "new_conclusion":"For entry-reached f11 paths under every unchanged original premise, all six checked-shift counts are below64 and alignment UD219795 is excluded by the preserved low-three-bit guard. No atomic effect or physical access premise is discharged.",
         "data_refusal_controls":controls,"scope":SCOPE}

def main():
 need(sys.platform=="linux" and sys.implementation.name=="cpython" and sys.flags.isolated==sys.flags.ignore_environment==sys.flags.no_site==sys.flags.dont_write_bytecode==1 and sys.flags.optimize==0 and __debug__,"isolated CPython")
 need(len(sys.argv)==3 and sys.argv[1]=="--method-sha256" and re.fullmatch("[0-9a-f]{64}",sys.argv[2]),"exact method invocation")
 need(dict(os.environ)=={"PATH":"/usr/bin:/bin","LC_ALL":"C"},"cleared fixed environment")
 resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
 resource.setrlimit(resource.RLIMIT_CPU,(45,45))
 resource.setrlimit(resource.RLIMIT_FSIZE,(2097152,2097152))
 resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 need(BASE.is_dir() and not BASE.is_symlink() and stat.S_IMODE(os.lstat(BASE).st_mode)==0o700,"private fixed root")
 own,_=whole(Path(__file__).absolute());need(identity(own)["sha256"]==sys.argv[2],"fixed new method")
 need(len(PINS)==19 and sum(p["bytes"] for p in PINS.values())==5943843 and sum(p["bytes"] for p in PINS.values())<MAX_TOTAL,"bounded nineteen inputs")
 os.mkdir(OUT,0o700)
 try:
  raw={k:whole(p["path"],p)[0] for k,p in PINS.items()}
  result=review(raw)
  for path,(b,receipt) in list(READS.items()):
   after,newreceipt=whole(path,receipt);need(after==b and newreceipt==receipt,"whole unchanged postread")
  need(len(READS)==20,"nineteen inputs plus method")
  result["method"]=identity(own);result["complete_twenty_postreads_equal"]=True
  result["whole_input_and_method_receipts"]=[receipt for b,receipt in READS.values()]
  result_id=newfile("shift-alignment-join.json",encoded(result))
  print(json.dumps({"schema":"heptakernel.f11-six-shift-and-alignment-terminal.v1","status":STATUS,"report":result_id,"shifts":6,"variable_exclusions":3,"constant_exclusions":3,"alignment_UD2":19795,"data_refusals":5,"complete_postreads":20,"scope":SCOPE},sort_keys=True),flush=True)
 except BaseException as e:
  trace=traceback.format_exc();sys.stderr.write(trace);sys.stderr.flush()
  try:newfile("failure.json",encoded({"schema":"heptakernel.f11-six-shift-and-alignment-failure.v1","status":"FAIL","error":str(e),"traceback":trace,"scope":SCOPE,"success_is_invalid":True}))
  except BaseException:pass
  raise
if __name__=="__main__":
 main()
