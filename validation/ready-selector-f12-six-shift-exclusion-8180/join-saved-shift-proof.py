# SPDX-License-Identifier: MIT
"""New finite saved-data join; never imports or calls a producer or target."""
import hashlib,json,os,pathlib,resource,stat,sys,traceback
BASE=pathlib.Path("/workspace/scratch/8180d1087e74/f12-six-shift-independent-l-01")
AUTH=pathlib.Path("/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01")
OUT=BASE/"joined-02"
PINS={
 "proof":(AUTH/"data-01/f12-pre-atomic-proof-result.json",3831708,"42bfb41bb6a0f9296e74e3695a750380d6649ccf9810ef9f8fbaa4b249a7f9fe","5aa552d0407f5ffc3aa12d108b6d393dceac3c9f"),
 "execution":(BASE/"inputs/prelock-original-execution.json",47118,"8a2801e2221969b4709717e949d0068de68b68e5b0ae0a2a649893b23c42a5ac","66c73843a036e3987ce728c925ca4729816c0b82"),
 "observer":(AUTH/"observe-f12-pre-atomic-once.mjs",24271,"5e28470b28a24df2f9fa73af4b737dbb7cef7d2820f55d12a55ef3e6581c2532","4717903655ee9823e6758738176a8eb7890d6c0d"),
 "checker":(AUTH/"prove-f12-pre-atomic.mjs",79892,"e56039ffd962ab3cf654ea18a4b2914195f598644a43ec663b09a8417035b6b0","96e5d49200d6e4ab34aa667693a0a68fcaa3c5e2"),
 "guards":(BASE/"readback-01/guard-readback.json",93119,"c6500592244f19535fa5fcc97bb1a6b0172fd0705acbdef0514ba803fc99d4b4","f323b1872a9c7f4ae7e4266153f2b53667e51eea"),
 "paper":(BASE/"source-domain-draft.json",9266,"dc0167f124b1622af65ae50866bd15423650a91ea5ae8db308cf008636a39bed","a7db5d238b35ee80704be63e3bfe684b2abb3e4f")}
def need(ok,why):
 if not ok:raise ValueError(why)
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(("blob "+str(len(b))+"\0").encode()+b).hexdigest()}
def same_id(a,b,label):
 need(all(a[k]==b[k] for k in ("bytes","sha256","git_blob")),label)
def snapshot(s):
 return tuple(getattr(s,k) for k in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns","st_nlink"))
READS={}
def read(path,pin=None):
 path=pathlib.Path(path)
 need(path.is_absolute(),"absolute data path")
 q=pathlib.Path("/")
 for part in path.parts[1:]:
  q=q/part
  need(not q.is_symlink(),"no symbolic link component")
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  before=os.fstat(fd)
  need(stat.S_ISREG(before.st_mode) and before.st_size<=4194304,"bounded regular input")
  with os.fdopen(fd,"rb",closefd=False) as stream:b=stream.read(4194305)
  after=os.fstat(fd);named=os.lstat(path)
  need(len(b)==before.st_size and snapshot(before)==snapshot(after)==snapshot(named),"whole stable named data")
 finally:os.close(fd)
 if pin:same_id(ident(b),pin,"complete pinned identity")
 READS.setdefault(str(path),(b,snapshot(before)))
 return b
def pairs(v):
 d={}
 for k,x in v:
  need(k not in d,"duplicate JSON key");d[k]=x
 return d
def nonfinite(x):raise ValueError("nonfinite JSON "+x)
def parse(b):return json.loads(b,object_pairs_hook=pairs,parse_constant=nonfinite)
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"))
def c(v):return {"k":"const","v":str(v),"b":v.bit_length()}
def var(name):return {"k":"var","name":name,"b":64}
def expr(k,*a,b=1):return {"k":k,"a":list(a),"b":b}
def conjuncts(conditions):
 out=[]
 def add(v):
  if v.get("k")=="bool_and":
   need(len(v["a"])==2,"binary positive conjunction")
   for a in v["a"]:add(a)
  else:out.append(v)
 for v in conditions:add(v)
 return out
def substitution(v,bindings):
 if isinstance(v,list):return [substitution(x,bindings) for x in v]
 if not isinstance(v,dict):return v
 if v.get("k")=="var" and v["name"] in bindings:return bindings[v["name"]]
 return {k:substitution(x,bindings) for k,x in v.items()}
def newfile(name,b):
 need(len(b)<=524288,"bounded review output")
 p=OUT/name;fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as stream:stream.write(b);stream.flush();os.fsync(stream.fileno())
 need(p.read_bytes()==b and stat.S_IMODE(p.stat().st_mode)==0o600,"complete private output readback")
 return ident(b)
def main():
 resource.setrlimit(resource.RLIMIT_CPU,(20,20))
 resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
 resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
 need(not OUT.exists(),"fresh review output");OUT.mkdir(mode=0o700)
 self_raw=read(pathlib.Path(__file__).resolve())
 raw={k:read(p,{"bytes":n,"sha256":s,"git_blob":g}) for k,(p,n,s,g) in PINS.items()}
 r,record,guards,paper=[parse(raw[k]) for k in ("proof","execution","guards","paper")]
 need(r["status"]=="CONDITIONAL_FIXED_F12_PRE_ATOMIC_REFINEMENT_PASS","fixed conditional result")
 need(record["schema"]=="heptakernel.ready-f12-pre-atomic-original-execution.v1" and record["new_author_observations"]==1,"one original new observation")
 need(record["original_initial"]["chunk_id"]=="21b5c0" and record["original_initial"]["session_id"]==record["session"]==34689,"exact original initial/session")
 term=record["original_terminal"]
 need(term["chunk_id"]=="5e3dbb" and term["exit_code"]==0 and term["output"]=="" and "session_id" not in term,"complete original terminal")
 need(record["polls"]==[term] and record["successful_original_exit"] is True and record["failure_json_absent_after_terminal"] is True,"original success and no failure marker")
 need(not (AUTH/"data-01/failure.json").exists(),"current saved failure marker absent")
 for k in ("checker","observer"):same_id(record[k],ident(raw[k]),"executed source "+k)
 same_id(record["result"],ident(raw["proof"]),"original whole result")
 need(record["scope"]=={k:0 for k in ("old_proof_calls","old_decoder_calls","old_project_methods","compiler_calls","object_loads","target_execution","CPU_emulation","guest_boots","refs_written")},"original data-only scope")
 for role,filename in (("stdout","proof-01.stdout"),("stderr","proof-01.stderr")):
  b=read(AUTH/filename,record[role]);need(b.decode()==record[role]["complete_text"],"whole original stream")
 need(record["stderr"]["bytes"]==0,"empty original stderr")
 summary=parse(record["stdout"]["complete_text"])
 same_id(summary["output"],ident(raw["proof"]),"complete stdout result")
 need(summary["complete_postreads_equal"] is True and summary["atomic_transferred"] is False and summary["CFG_edges"]==492,"original result completion scope")
 observer=raw["observer"].decode("ascii")
 lo=observer.index("const FIXED=")+len("const FIXED=");hi=observer.index("\n};",lo)+2
 fixed=parse(observer[lo:hi]);need(len(fixed)==21,"all fixed observer inputs")
 current={**fixed,"self":{"path":str(PINS["observer"][0]),**ident(raw["observer"])}}
 need(set(current)==set(r["observer"]["inputs"]),"all 22 captured inputs")
 receipts={x["role"]:x for x in record["fixed_input_postreads"]}
 need(len(receipts)==len(record["fixed_input_postreads"])==22 and set(receipts)==set(current),"22 unique original postread receipts")
 for role,pin in current.items():
  b=read(pin["path"],pin)
  same_id(r["observer"]["inputs"][role],ident(b),"proof original whole input "+role)
  same_id(receipts[role],ident(b),"original record input "+role)
  need(r["observer"]["inputs"][role]["complete_postread_equal"] is True and receipts[role]["complete_postread_equal"] is True,"original complete postread")
 need(r["observer"]["complete_postreads_equal"] is True and r["observer"]["selected_decoded_edges_match_preinstruction_cut"] is True,"whole graph and input completion")
 need(r["all_source_traps_unreachable_claimed"] is False and r["atomic_memory_or_fence_effects_qualified"] is False,"retain original scope")
 need(r["selected_instruction_count"]==478 and r["transferred_instruction_count"]==477 and r["CFG_edge_count"]==492,"exact new proof scope")
 need(guards["status"]=="FIXED_ORIGINAL_SUFFIX_AND_SIX_GUARD_WINDOWS_BOUND" and guards["postreads_equal"] is True,"independent saved byte windows")
 same_id(guards["function"],r["observer"]["complete_source_function_identities"]["f12"],"whole same f12 function")
 same_id(paper["function"],guards["function"],"written range proof same function")
 for role in ("source","object","prefix","suffix"):same_id(guards["inputs"][role],current[role],"same original bytes "+role)
 blocks={x["name"]:x for x in r["blocks"]}
 need(len(blocks)==9,"nine selected blocks")
 specs=[
  ("decode","gen",22911,22905,22909,22913,-544,-592,c(32),(32,32)),
  ("check","marker",23184,23178,23182,23186,-656,-736,var("f12.check.cursor"),(0,31)),
  ("check","upper",23311,23305,23309,23313,-800,-816,expr("sub64",var("f12.check.num"),c(1),b=64),(1,31)),
  ("remove","bit",24490,24484,24488,24492,-1312,-1344,var("f12.remove.rpick"),(0,31)),
  ("compensate","afterhigh",24762,24756,24760,24764,-1472,-1520,c(32),(32,32)),
  ("compensate","restorehigh",24794,24788,24792,24796,-1472,-1536,c(32),(32,32))]
 need(sum(op["op"] in ("int.shl.checked","int.shr.checked") for b in blocks.values() for op in b["source_operations"])==6,"exact six source checked shifts")
 joins=[]
 for name,result,trap,cmpoff,jboff,shiftoff,countslot,outslot,count,interval in specs:
  b=blocks[name];ops=[x for x in b["source_operations"] if x["name"]==result]
  need(len(ops)==1 and ops[0]["op"] in ("int.shl.checked","int.shr.checked"),"source shift")
  sources=[(i,x) for i,x in enumerate(b["source_paths"]) if x["kind"]=="trap" and x["source_shift"]==result]
  need(len(sources)==1,"unique source checked-shift trap")
  si,sp=sources[0];matches=[x for x in b["all_matches"] if x["source_path"]==si]
  need(len(matches)==1,"unique source-machine trap match")
  match=matches[0];mp=b["machine_paths"][match["machine_path"]]
  need(match["all_assignment_values_equal"] is True and match["all_edge_arguments_return_or_atomic_arguments_equal"] is True,"complete local match")
  need(sp["condition"]==mp["condition"] and sp["assigned"]==mp["assigned"],"actual local trap condition and prior assignments equal")
  need(mp["kind"]=="trap" and mp["trace"][-1]["offset"]==trap and mp["trace"][-1]["op"]=="ud2","exact matched trap instruction")
  window=next(w for w in guards["windows"] if w["UD2"]==trap)
  need((window["CMP"],window["JB"],window["shift"],window["count_qword"],window["result_qword"])==(cmpoff,jboff,shiftoff,countslot,outslot),"independent raw crosswalk")
  observed=[]
  for pi,p in enumerate(b["machine_paths"]):
   traces={x["offset"]:x for x in p["trace"]}
   if cmpoff not in traces:continue
   load,comparison,branch=[traces[o] for o in (cmpoff-7,cmpoff,jboff)]
   need(load["register_writes"]==[{"register":"rcx","operand_width":64,"value":count}],"full RCX source count")
   need(load["memory_reads"]==[{"address":{"k":"ptr","region":"frame","offset":countslot},"width":64,"value":count}],"actual count qword")
   cf=c(1) if count==c(32) else expr("lt",count,c(64))
   need(comparison["flags_written"]["CF"]==cf and comparison["flags_source"]==cmpoff,"fresh unsigned comparison")
   need(branch["flags_read"]==[{"flag":"CF","value":cf,"writer":cmpoff}],"adjacent JB consumes exact comparison")
   if shiftoff in traces:
    t=traces[shiftoff];need(t["checked_count_lemma"]["full_count"]==count and t["checked_count_lemma"]["guard"]==cf,"whole count before CL masking")
    assigned=[x for x in p["assigned"] if x["name"]==result]
    need(len(assigned)==1 and len(t["register_writes"])==1 and t["register_writes"][0]["value"]==assigned[0]["value"],"source result and full machine shift expression")
    stores=[x for t in p["trace"] for x in t["memory_writes"] if x["address"]=={"k":"ptr","region":"frame","offset":outslot}]
    need(len(stores)==1 and stores[0]["width"]==64 and stores[0]["value"]==assigned[0]["value"],"actual result qword")
   observed.append({"machine_path":pi,"CF_writer":cmpoff,"CF_read":jboff,"normal_shift_reached":shiftoff in traces})
  need(observed,"every checked shift has observed saved paths")
  joins.append({"block":name,"source_result":result,"source_operation":ops[0],"source_path":si,"machine_path":match["machine_path"],"UD2":trap,"RCX":count,"range":list(interval),"saved_path_reads":observed,"local_trap_condition":sp["condition"],"source_assignments_before_trap":sp["assigned"],"local_match_complete":True})
 entry=r["entry_relation"]
 need([p["name"] for p in entry["entry_parameters"]]==["slot","before","count","current","selected"] and all(p["type"]=="u64" for p in entry["entry_parameters"]),"exact typed entry")
 paths=entry["entry_to_terminal_paths"];traps=[p for p in paths if p["kind"]=="trap"]
 need(len(paths)==10 and len(traps)==3,"complete conservative terminal inventory")
 need({p["machine_trap_offset"] for p in traps}=={23184,23311,24490},"all remaining variable shift traps")
 n,cur,sel=[var("f12.entry."+s) for s in ("count","current","selected")]
 bounds=[expr("lt",c(1),n),expr("le",n,c(32)),expr("lt",cur,n),expr("lt",sel,n)]
 discharged=[]
 for p in traps:
  relation=p["relations"][-1];bindings=relation["parameter_bindings"];atoms=conjuncts(p["condition"]);aset={canon(x) for x in atoms}
  need(all(canon(a) in aset for a in bounds),"positive original entry range guards retained")
  trap=p["machine_trap_offset"];j=next(x for x in joins if x["UD2"]==trap)
  count=substitution(j["RCX"],bindings)
  need(canon(expr("not",expr("lt",count,c(64)))) in aset,"exact entry bad-count predicate")
  if trap==23184:
   need(count==cur and bindings["f12.check.num"]==n,"cursor preserved through phi bindings")
   reason="0 <= current < count <= 32 implies current <= 31, contradicting current >= 64."
  elif trap==23311:
   need(count==expr("sub64",n,c(1),b=64) and bindings["f12.check.cursor"]==cur,"count preserved through phi bindings")
   reason="1 < count <= 32 prevents unsigned underflow; count-1 is 1..31, contradicting count-1 >= 64."
  else:
   need(count.get("k")=="call_f38" and count.get("b")==64,"helper result remains a full u64 term")
   choose=next(x for x in p["relations"] if x["block"]=="choose")
   pick=next(x["value"] for x in choose["instantiated_assignments"] if x["name"]=="pick")
   claim=next(x for x in p["relations"] if x["block"]=="claim")
   need(count==pick==claim["parameter_bindings"]["f12.claim.dpick"] and claim["parameter_bindings"]["f12.claim.dtarget"]==sel,"pick and selected preserved into claim/remove")
   need(any(a.get("k")=="eq" and (a["a"]==[count,sel] or a["a"]==[sel,count]) for a in atoms),"positive matched equality retained")
   reason="claim.matched equates the actual full-u64 pick to selected; 0 <= selected < count <= 32 yields pick <= 31. No intrinsic helper range is used."
  discharged.append({"UD2":trap,"source_shift":p["source_shift"],"route":p["route"],"entry_count":count,"range_facts":bounds,"complete_entry_condition":p["condition"],"final_parameter_bindings":bindings,"independent_integer_argument":reason,"unreachable_under_original_premises":True})
 constants=entry["constant_excluded_paths"]
 need(len(constants)==5 and all(p["kind"]=="trap" and c(0) in p["condition"] for p in constants),"five constant-false path instances")
 need(sum(p["route"]==["start","decode"] for p in constants)==1 and sum(p["route"][-1]=="compensate" for p in constants)==4,"constant shifts on one decode and two compensate routes")
 for j in joins:
  if j["UD2"] in (22911,24762,24794):need(j["RCX"]==c(32) and j["local_trap_condition"]==[c(0)],"three constant count-32 trap predicates")
 alignment=blocks["compensate"]["extra_architectural_paths"]
 need(len(alignment)==1 and alignment[0]["offset"]==24866 and len(entry["derived_block_invariants"])==2,"separate alignment record retained")
 need(r["complete_activation_memory"]["covered_span"]==[-4432,16],"complete activation premise")
 for path,(b,st) in list(READS.items()):
  now=read(path,ident(b));need(now==b and snapshot(os.lstat(path))==st,"review complete postread")
 report={"schema":"heptakernel.f12-six-shift-saved-proof-independent-join.v1","status":"SIX_CHECKED_SHIFT_UD2_EXCLUDED_UNDER_UNCHANGED_PREMISES","method":ident(self_raw),"fixed_primary_inputs":{k:ident(v) for k,v in raw.items()},"original_terminal":term,"original_initial":record["original_initial"],"original_observer_22_inputs_verified":True,"all_review_input_postreads_equal":True,"review_input_file_count":len(READS),"six_local_guard_joins":joins,"three_nonconstant_entry_exclusions":discharged,"five_constant_excluded_instances":constants,"separate_alignment":{"UD2":24866,"not_one_of_six_source_checked_shifts":True,"author_derived_entry_invariants":entry["derived_block_invariants"],"independently_reproved_here":False},"unchanged_original_preconditions":r["preconditions"],"new_conclusion":"For entry-reached f12 paths covered by the original conditional theorem, none of its six source checked-shift guards reaches UD2. This uses saved local machine/source joins and the explicit written integer inequalities. The original result remains unchanged.","original_scope_preserved":{"atomic_memory_or_fence_effects_qualified":False,"physical_mapping_or_alias_proof":False,"hardware_faults_excluded":False,"IRQ_or_SMP_qualified":False,"full_caller_runtime_qualified":False},"execution_counts":{"author_proof":0,"author_decoder":0,"compiler":0,"target":0,"emulator":0,"guest":0}}
 out=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
 id=newfile("shift-proof-join.json",out)
 print(json.dumps({"status":report["status"],"report":id,"six_shifts":6,"new_nonconstant_exclusions":3,"constant_path_instances":5,"separate_alignment_UD2":24866,"complete_postreads":len(READS),"author_or_target_calls":0},sort_keys=True))
try:main()
except BaseException as e:
 fail={"schema":"heptakernel.f12-six-shift-saved-proof-independent-join-failure.v1","error":str(e),"trace":traceback.format_exc(),"author_or_target_calls":0}
 if OUT.is_dir():
  try:newfile("failure.json",(json.dumps(fail,indent=2)+"\n").encode())
  except BaseException:pass
 sys.stderr.write(json.dumps(fail,indent=2)+"\n");raise
