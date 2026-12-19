#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New bounded saved-data review; no author method or target is imported or called."""
import hashlib,json,os,re,resource,signal,stat,struct,sys,traceback
ROOT="/tmp/heptakernel-8180-f11-tail-peer-l-01"
OUT=ROOT+"/data-02"
PINS=json.loads("[{\"role\":\"source\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/stack-source.hepta\",\"bytes\":85613,\"sha256\":\"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5\",\"git_blob\":\"d4de068775008199b30699cd89f756220d5b8f6a\"},{\"role\":\"object\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/stack-object.data\",\"bytes\":73120,\"sha256\":\"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469\",\"git_blob\":\"ee8035b0ebab314f02a2bfa7f262f80721dd24bd\"},{\"role\":\"decoder\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoded-report.json\",\"bytes\":1119459,\"sha256\":\"e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812\",\"git_blob\":\"8b58ec397e5e4be45fb1469dbef28a812cda8928\"},{\"role\":\"execution\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoder-original-execution.json\",\"bytes\":14889,\"sha256\":\"e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9\",\"git_blob\":\"57153152d32e6a99458e7fcafa4c3374e9b594d4\"},{\"role\":\"stdout\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoder.stdout\",\"bytes\":1272,\"sha256\":\"5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619\",\"git_blob\":\"7248325cbfdb0c50bc14f39eef848fbc23e74f0f\"},{\"role\":\"stderr\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoder.stderr\",\"bytes\":0,\"sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"git_blob\":\"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391\"},{\"role\":\"primitive\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-tail-interface.json\",\"bytes\":14821,\"sha256\":\"ac756bb9b77acf1a557bcd1ab864dc9415de6baa8c8577ab638a11a675b2439e\",\"git_blob\":\"d40f3cb36507a26d538b9958bd4636af69bb1911\"},{\"role\":\"decoder_source\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoder-source.py.txt\",\"bytes\":60763,\"sha256\":\"9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d\",\"git_blob\":\"c7ef7a67c520923963621590a006937a3cc18cc8\"},{\"role\":\"decoder_launch\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/inputs/f11-decoder-frozen-launch.json\",\"bytes\":4364,\"sha256\":\"d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393\",\"git_blob\":\"7b8b657939fd55a530e25f804f5013dd1cfdd96c\"},{\"role\":\"method\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/prove-f11-post-cas-tail.py\",\"bytes\":60483,\"sha256\":\"34aaa65324737bb67f2ac9fe080d92a982489b9e5900630254ec69c881b74d8f\",\"git_blob\":\"1cfa62de15ff0940d2bc277b7ce5b9c59689e625\"},{\"role\":\"tail_report\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/data-01/post-cas-tail-report.json\",\"bytes\":135565,\"sha256\":\"361a1720894c52fa9d1eaee1e3a5e59152d3ce83c2466a63c3f0874fd31faeb0\",\"git_blob\":\"6b86824e7fa81d94af3c7648bdb3c0b69a7abbfa\"},{\"role\":\"tail_execution\",\"path\":\"/tmp/heptakernel-8180-f11-tail-peer-l-01/inputs/original-execution.json\",\"bytes\":5612,\"sha256\":\"1a9cfc28d82d104fe701fe9bcf30160d1cef20ce0f4367ab3d7e4426d2a353f2\",\"git_blob\":\"0ac84c1e832abfae15b8f643092b86fdb6759569\"},{\"role\":\"preparation\",\"path\":\"/tmp/heptakernel-8180-f11-tail-staging-01/preparation-report.json\",\"bytes\":21462,\"sha256\":\"637654bfc38ef0331d52975d01230466aa4072720e88a5f67fcb0e8b79394274\",\"git_blob\":\"163885a2c3d6e75a331f4de8d6590557a21be90a\"},{\"role\":\"recipe\",\"path\":\"/tmp/heptakernel-8180-f11-tail-peer-l-01/inputs/expected-recipe.json\",\"bytes\":8867,\"sha256\":\"dc72207afa518fabc6bf4c8ac2779dd5eff8290c1cc9fbd37c22fd04fe49baa7\",\"git_blob\":\"faed1170517df7eeeacccbeacdebe1465977aa07\"},{\"role\":\"tail_stdout\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/tail-01.stdout\",\"bytes\":970,\"sha256\":\"385d4159bcceb118467d817b670b7a1095d1f7176229a0e795759e82d255fa6f\",\"git_blob\":\"3835044a88294a46d24fd8ae63bd488782abc748\"},{\"role\":\"tail_stderr\",\"path\":\"/tmp/heptakernel-8180-f11-post-cas-tail-r-01/tail-01.stderr\",\"bytes\":0,\"sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"git_blob\":\"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391\"}]")
def need(ok,why):
 if not ok: raise ValueError(why)
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def trio(x): return {k:x[k] for k in ("bytes","sha256","git_blob")}
def stamp(s): return [s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink]
def whole(path,pin=None):
 need(os.path.isabs(path) and os.path.normpath(path)==path,"absolute canonical path")
 current="/"
 for part in path.split("/")[1:]:
  current=os.path.join(current,part);x=os.lstat(current)
  need(not stat.S_ISLNK(x.st_mode),"no symlink path")
 s=os.lstat(path);need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=2097152,"bounded regular")
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  need(stamp(os.fstat(fd))==stamp(s),"path/open identity")
  with os.fdopen(fd,"rb",closefd=False) as f: b=f.read(2097153)
  need(stamp(os.fstat(fd))==stamp(s),"stable fd")
 finally: os.close(fd)
 need(len(b)==s.st_size and stamp(os.lstat(path))==stamp(s),"stable complete path")
 i=ident(b)
 if pin is not None: need(i==trio(pin),"whole input identity")
 return b,{"path":path,**i,"stat":stamp(s)}
def pairs(rows):
 x={}
 for k,v in rows: need(k not in x,"duplicate JSON key");x[k]=v
 return x
def j(b):
 def nonfinite(x): raise ValueError("nonfinite JSON")
 return json.loads(b.decode("ascii"),object_pairs_hook=pairs,parse_float=str,parse_constant=nonfinite)
def edge_key(x): return (x["from"],str(x["to"]))
def write_new(path,b):
 need(len(b)<=524288,"result bound")
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f: f.write(b);f.flush();os.fsync(f.fileno())
 need(whole(path)[0]==b,"result readback")
def serial(x): return (json.dumps(x,sort_keys=True,indent=2)+"\n").encode("ascii")
def review(raw,observed):
 r=j(raw["tail_report"]);o=j(raw["tail_execution"]);p=j(raw["preparation"]);recipe=j(raw["recipe"])
 d=j(raw["decoder"]);old=j(raw["execution"]);c=j(raw["primitive"])
 need(r["schema"]=="heptakernel.ready-selector-f11-post-cas-tail-relation.v1" and r["status"]=="CONDITIONAL_POST_CAS_TAIL_RELATION_PASS","actual tail schema")
 need(o["status"]=="NEW_TAIL_ORIGINAL_EXIT_ZERO" and o["original_initial"]==o["original_terminal"],"original terminal")
 need(o["original_terminal"]["chunk_id"]=="2dfbdd" and o["original_terminal"]["exit_code"]==0 and o["unique_new_tail_invocations"]==1,"one original successful terminal")
 need(o["invocation"]["cmd"]==recipe["command"] and all(o["invocation"][k]==v for k,v in recipe["exec_options"].items()),"exact original recipe command")
 need(o["method"]==ident(raw["method"])==r["method"]==recipe["method"] and o["recipe"]==ident(raw["recipe"]),"complete method and recipe")
 need(o["report"]==ident(raw["tail_report"]) and o["preparation"]["new_preparation_report"]==ident(raw["preparation"]),"actual report and preparation")
 need(o["stdout"]["complete_text"].encode()==raw["tail_stdout"] and trio(o["stdout"])==ident(raw["tail_stdout"]),"whole original stdout")
 need(raw["tail_stderr"]==b"" and o["stderr"]["complete_text"]=="" and trio(o["stderr"])==ident(b""),"whole empty stderr")
 need(o["failure_marker_absent"] is True and o["output_directory_names"]==["post-cas-tail-report.json"] and o["complete_source_and_input_postreads_equal"] is True,"original completion custody")
 summary=j(raw["tail_stdout"]);need(summary["report"]==ident(raw["tail_report"]) and summary["status"]==r["status"] and summary["complete_postreads_equal"] is True,"stdout full binding")
 need(p["status"]=="FRESH_TEN_WHOLE_FILES_READY_NO_CHECKER_INVOCATION" and p["plan"]["files"]==10 and p["plan"]["bytes"]==1434784 and len(p["copied"])==10,"preparation")
 original_roles=set(r["inputs"])|{"method"}
 need(original_roles=={x["role"] for x in p["copied"]} and sum(len(raw[k]) for k in original_roles)==1434784,"all ten originals")
 for x in p["copied"]:
  role=x["role"];need(trio(x["source_before"])==ident(raw[role])==trio(x["destination_after"]),"whole copy")
  need(x["source_before"] in p["source_postreads"],"preparation original postread")
  need(x["destination_after"]["mode"]=="0600" and x["destination_after"]["path"]==observed[role]["path"],"copied path/mode")
 for role,pin in r["inputs"].items(): need(pin==ident(raw[role]),"full original input "+role)
 need(r["complete_input_and_source_postreads_equal"] is True and r["requires_original_successful_process_terminal_and_complete_stderr"] is True,"report postreads")
 need(old["original_terminal"]["chunk_id"]=="2198e4" and old["original_terminal"]["exit_code"]==0 and old["new_decoder_invocations"]==1,"old original")
 need(trio(old["report"])==ident(raw["decoder"]) and old["report"]["standalone_git_blob_created_and_complete_readback_equal"] is True and raw["stderr"]==b"","old result and error")
 need(all(v is False for v in r["scope"].values()),"qualification exclusions")
 obj=raw["object"];need(obj[:7]==b"\x7fELF\x02\x01\x01","ELF64 LE data")
 eh=struct.unpack_from("<16sHHIQQQIHHHHHH",obj,0)
 need(eh[1:4]==(1,62,1) and eh[11]==64 and 2<=eh[12]<=32 and eh[6]+64*eh[12]<=len(obj),"bounded data section table")
 sh=struct.unpack_from("<IIQQQQIIQQ",obj,eh[6]+64)
 need(sh[1]==1 and sh[2]==6 and sh[4]==64 and sh[5]==72470 and sh[4]+sh[5]<=len(obj),"fixed text bounds")
 text=obj[64:64+72470];need(ident(text)==r["text"]["identity"] and r["text"]["file_offset"]==64,"whole text")
 h=raw["source"].decode("ascii");fn=r["source"]["full_function_text"]
 need(h[22640:22640+len(fn)]==fn and ident(fn.encode())==r["source"]["whole_function"]==c["fixed_evidence"]["f11_function"],"complete HIA f11")
 decl=[]
 for line in fn.splitlines():
  if line.startswith("block "):
   match=re.fullmatch(r"block [a-zA-Z0-9_]+\((.*)\)",line);need(match is not None,"source block")
   items=match.group(1).split(",") if match.group(1) else []
  else:
   match=re.match(r"  ([a-zA-Z0-9_]+):(u64|bool) =",line);items=[match[1]+":"+match[2]] if match else []
  for item in items:
   name,typ=item.split(":");need(name not in [x["name"] for x in decl],"unique SSA")
   decl.append({"name":name,"type":typ,"offset":-32-16*len(decl)})
 need(len(decl)==70 and decl==r["source"]["declarations"],"all source slots")
 selected=[x for x in d["instructions"] if 19816<=x["text_offset"]<19922 or 19962<=x["text_offset"]<20002]
 need(len(selected)==27 and selected==r["instructions"] and r["intervals"]==[[19816,19922],[19962,20002]],"all rich rows")
 by={x["text_offset"]:x for x in selected};need(len(by)==27,"unique rows")
 edges=[];whole_raw=b""
 for a,b in r["intervals"]:
  cursor=a
  for x in selected:
   if not a<=x["text_offset"]<b: continue
   off=x["text_offset"];v=bytes.fromhex(x["raw_hex"])
   need(off==cursor and x["size"]==len(v) and x["next_offset"]==off+len(v) and text[off:off+len(v)]==v,"whole contiguous raw")
   cursor+=len(v);whole_raw+=v
   if v==b"\xc3": targets=["return"]
   elif v[:1]==b"\xe9":
    need(len(v)==5,"rel32 JMP");targets=[cursor+int.from_bytes(v[1:],"little",signed=True)]
   elif v[:2]==b"\x0f\x84":
    need(len(v)==6,"rel32 JE");targets=[cursor+int.from_bytes(v[2:],"little",signed=True),cursor]
   else: targets=[cursor]
   for target in targets:
    need(target=="return" or target in by,"tail-only edge target")
    edges.append({"from":off,"to":target})
  need(cursor==b,"complete interval")
 need(len(whole_raw)==146 and ident(whole_raw)==r["concatenated_selected_raw_identity"],"complete146 bytes")
 need(len(edges)==28 and len({edge_key(x) for x in edges})==28,"all unique edges")
 rel=r["conditional_relation"]
 for value in [r["complete_CFG_edges"],rel["complete_CFG_edges"]]: need(sorted(value,key=edge_key)==sorted(edges,key=edge_key),"all28 edge join")
 need(rel["complete_instruction_coverage"]==sorted(by) and rel["CAS_flags_consumed"] is False and rel["CAS_flags_at_entry"]=={x:"UNKNOWN" for x in ["AF","CF","OF","PF","SF","ZF"]},"coverage and CAS unknown")
 need(rel["ZF_writer_relation"]==[{"consumer":19840,"writer":19837},{"consumer":19863,"writer":19860}],"fresh writer relation")
 need(rel["domain"]=="All q,e in unsigned 64-bit bit patterns; two complementary equality classes." and rel["partition_exhaustiveness"]=="q=e or q!=e; no numeric sample representatives are used.","full symbolic domain")
 Q=["variable64","q"];E=["variable64","e"];EQ=["eq64",Q,E];NE=["not",EQ]
 BOOL=["boolean_word",64,EQ];OUTPTR=["symbolic_pointer","saved_output"]
 BP=["variable64","saved_caller_BP"];PC=["variable64","saved_return_PC"]
 need([x["partition"] for x in rel["routes"]]==["q == e","q != e"],"two complementary symbolic routes")
 expected_routes=[([19816,19823,19830,19837,19840,19843,19846,19853,19860,19863,19869,19879,19882,19892,19899,19906,19913,19920,19921],0,-1104,19892,19913,"success",[19879]),([19816,19823,19830,19837,19840,19843,19846,19853,19860,19863,19874,19962,19972,19979,19986,19993,20000,20001],66,-1136,19972,19993,"stale",[])]
 traces=0;union=set();path_edges=set();route_rows=[]
 for route,(path,value,result_slot,result_store,output_pc,block,fences) in zip(rel["routes"],expected_routes):
  ts=route["trace"];need([x["offset"] for x in ts]==path and route["instructions_on_path"]==len(path),"whole route")
  need(route["source_return_constant"]==value and route["source_block"]==block and route["normal_fences"]==fences,"source and fence route")
  initial={-1040:(E,"preserved_postprimitive_premise"),-8:(OUTPTR,"preserved_postprimitive_premise"),0:(BP,"preserved_control_premise"),8:(PC,"preserved_control_premise")}
  cells=dict(initial);allreads=[];allwrites=[];allflags=[];flag_writer=None;flag_value=None
  for index,t in enumerate(ts):
   off=t["offset"];ins=by[off];traces+=1;union.add(off)
   need(t["raw_hex"]==ins["raw_hex"] and t["op"]==ins["mnemonic"],"saved trace raw/op")
   nxt=path[index+1] if index+1<len(path) else "return"
   need(t["next"]==nxt and {"from":off,"to":nxt} in edges,"trace edge")
   path_edges.add((off,str(nxt)))
   reads=t["flags_read"]
   if off in (19840,19863):
    expected=EQ if off==19840 else NE;writer=19837 if off==19840 else 19860
    need(reads==[{"flag":"ZF","value":expected,"writer":writer}] and flag_writer==writer and flag_value==expected,"fresh saved flag origin")
   else: need(reads==[],"no hidden flag consumption")
   for flag in reads: allflags.append({"instruction":off,**flag})
   fw=t["flags_written"]
   if off==19837: need(fw["ZF"]==EQ and len(fw)==6,"comparison expression");flag_writer=off;flag_value=EQ
   elif off==19860: need(fw["ZF"]==NE and fw["CF"]==["boolean",False] and fw["OF"]==["boolean",False],"TEST expression");flag_writer=off;flag_value=NE
   else: need(fw=={},"no other flag writer")
   if off==19840:
    need(t["register_writes"]==[{"register":"al","value":["boolean_word",8,EQ],"preserved_bits":[8,64],"whole_parent":["replace_low8",Q,["boolean_word",8,EQ]]}],"AL preserves high56")
   if off==19843:
    need(t["register_writes"]==[{"register":"eax","whole_parent":BOOL,"zero_extension_into_bits":[8,64]}],"MOVZX/EAX zeroes high56")
   for x in t["memory_reads"]:
    slot=x["offset"];need(x["bytes"]==8 and slot%8==0 and slot in cells,"initialized aligned read")
    need((x["value"],x["writer"])==cells[slot] and x["region"]==("control" if slot in (0,8) else "private_activation"),"recorded memory last writer")
    allreads.append(x)
   for x in t["memory_writes"]:
    need(x["bytes"]==8,"whole qword write")
    if x["region"]=="private_activation":
     slot=x["offset"];need(slot in (-1072,-1088,result_slot) and slot%8==0,"only listed private stores")
     wanted=Q if slot==-1072 else BOOL if slot==-1088 else ["constant",64,value]
     need(x["value"]==wanted,"private stored expression");cells[slot]=(wanted,off)
    else:
     need(x=={"bytes":8,"offset":output_pc,"physical_nonaliasing_is_explicit_premise":True,"pointer":OUTPTR,"region":"external_result","value":["constant",64,value]} and off==output_pc,"one full external output")
    allwrites.append(x)
   if off==19863: need(t["branch"]=={"condition":NE,"next":nxt,"partition":route["partition"],"taken":value==66},"branch equality partition")
   if off==19879: need(t["normal_MFENCE_completion_is_a_premise"] is True and t["physical_ordering_or_shared_value_at_return_proved"] is False,"conditional fence")
  need(all(cells[k]==v for k,v in initial.items()),"expected/output/control cells unchanged")
  need(route["memory_reads"]==allreads and route["memory_writes"]==allwrites and route["flags_read"]==allflags,"all saved event summaries")
  need(len(allreads)==7 and len(allwrites)==4 and len(allflags)==2,"event counts")
  need(route["output_write"]==allwrites[-1] and route["returned"]=={"caller_BP":BP,"post_RET_RSP":["frame_address","P",16],"ret_offset":path[-1],"return_pc":PC},"full controls and output")
  need(route["no_return_is_asserted_if_fence_or_epilogue_fails"] is True and route["no_shared_value_at_return_is_inferred"] is True,"normality and shared cell limits")
  route_rows.append({"partition":route["partition"],"instructions":len(path),"return":value,"fences":fences,"expected_and_controls_preserved":True,"saved_flag_reads":allflags})
 need(traces==37 and union==set(by) and path_edges=={edge_key(x) for x in edges},"complete37 traces/27rows/28edges")
 evidence=r["original_data_evidence"];prem=r["explicit_premises"]
 need(evidence["complete_contract_environment_preserved"]==c["environment"] and evidence["normal_fence_limits_preserved"]==c["normal_mfence"],"all physical/concurrency/normal/CET premises preserved")
 need(evidence["q_is_event_value_not_entry_or_return_time_shared_memory"]==c["cell"]["q"] and evidence["primitive_contract"]==ident(raw["primitive"]),"primitive exact custody")
 need(evidence["no_pre_LOCK_proof_is_adopted"] is True and evidence["primitive_is_adopted_only_as_explicit_conditional_premise"] is True,"no preproof or hardware promotion")
 need(evidence["preceding_LOCK_record_bound_not_transferred"]==next(x for x in d["instructions"] if x["text_offset"]==19811),"LOCK raw binding only")
 need(prem["complete_activation_half_open"]==[-1712,16] and prem["frame_allocation_bytes"]==1712 and prem["entry_text_offset"]==19816,"f11 complete activation")
 need([(x["offset"],x["bytes"]) for x in prem["private_qwords"]]==[(-1040,8),(-8,8),(0,8),(8,8)],"expected/out/BP/RET entry cells")
 need(prem["registers"]["RAX"]=="q" and prem["registers"]["RBP"]=="P" and prem["registers"]["RSP"]=="P-1712","normal tail entry")
 need(prem["pre_LOCK_relation_actual_result_adopted"] is False and prem["primitive_runtime_admission"] is False,"scope admission false")
 names=["SETE wrong 64-bit parent","MOVZX loses high-zero metadata","expected-value load names desired-value cell","conditional branch metadata disagrees with rel32","MFENCE wrongly invalidates ZF","SETE with only forgotten CAS flags"]
 need(r["controls"]["count"]==6 and [x["name"] for x in r["controls"]["cases"]]==names and all(x["result"]=="REJECT" and x["message"] for x in r["controls"]["cases"]),"six original refusal results")
 need(rel["source_tail"]["source_derived_slots"]=={"afterword":-1040,"bad":-1120,"match":-1088,"ok":-1104,"retry":-1136,"rollbackword":-1056,"seen":-1072},"source-specific slots")
 need(rel["source_tail"]["source_invalid_return_is_not_proved_by_this_checker"] is True and rel["source_tail"]["excluded_machine_interval"]==[19922,19962],"invalid65 excluded")
 need(summary["instructions"]==27 and summary["bytes"]==146 and summary["CFG_edges"]==28 and summary["negative_controls"]==6 and summary["normal_source_returns"]==[0,66],"actual stdout")
 return {"schema":"heptakernel.f11-tail-independent-saved-data-review.v1","status":"COMPLETE_SAVED_TAIL_DATA_RELATIONS_AGREE","original_tail_terminal":"2dfbdd","original_decoder_terminal":"2198e4","whole_original_files":10,"whole_original_bytes":1434784,"raw_instructions":27,"raw_bytes":146,"edges":28,"saved_trace_rows":37,"source_declarations":70,"routes":route_rows,"all_original_refusals_recorded":6,"whole_environment_preserved":c["environment"],"remaining_obligations":r["remaining_obligations"],"scope":{"author_method_calls":0,"refusal_controls_rerun":0,"old_decoder_or_proof_calls":0,"compiler_calls":0,"CPU_emulation":False,"target_execution":False,"guest_calls":0,"ref_updates":0,"hardware_or_full_caller_qualification":False}}
def main():
 need(sys.platform=="linux" and sys.implementation.name=="cpython" and sys.flags.isolated==sys.flags.no_site==sys.flags.dont_write_bytecode==1 and __debug__,"isolated CPython")
 need(set(os.environ)=={"PATH","LC_ALL"} and os.environ["LC_ALL"]=="C" and os.environ["PATH"]=="/usr/local/bin:/usr/bin:/bin","cleared environment")
 os.umask(0o077)
 resource.setrlimit(resource.RLIMIT_CPU,(30,30));resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
 resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(60)
 need(not os.path.lexists(OUT),"fresh data output")
 need(os.listdir("/tmp/heptakernel-8180-f11-post-cas-tail-r-01/data-01")==["post-cas-tail-report.json"],"original output has no failure or extra file")
 raw={};observed={}
 own,own_obs=whole(os.path.abspath(__file__))
 for pin in PINS:
  b,obs=whole(pin["path"],pin);need(stat.S_IMODE(obs["stat"][2])==0o600,"original600 input")
  need(pin["role"] not in raw,"unique input role");raw[pin["role"]]=b;observed[pin["role"]]=obs
 need(len(raw)==16 and sum(len(x) for x in raw.values())==1607260,"full input budget")
 result=review(raw,observed)
 for pin in PINS:
  b,obs=whole(pin["path"],pin);need(b==raw[pin["role"]] and obs==observed[pin["role"]],"whole original postread")
 need(whole(os.path.abspath(__file__))==(own,own_obs),"whole reviewer source postread")
 result.update(method=ident(own),inputs=observed,all_16_inputs_and_reviewer_postreads_equal=True)
 os.mkdir(OUT,0o700);body=serial(result);write_new(OUT+"/saved-data-review.json",body)
 print(json.dumps({"status":result["status"],"report":ident(body),"original_tail_terminal":"2dfbdd","rows":27,"edges":28,"trace_rows":37,"author_calls":0},sort_keys=True),flush=True)
if __name__=="__main__":
 try: main()
 except BaseException as error:
  failure={"schema":"heptakernel.f11-tail-independent-saved-data-failure.v1","status":"FAIL","first_type":type(error).__name__,"first_message":str(error)[:1024],"traceback":traceback.format_exc()[:4096],"any_success_receipt_is_not_authoritative":True,"author_calls":0}
  try:
   if not os.path.lexists(OUT): os.mkdir(OUT,0o700)
   write_new(OUT+"/failure.json",serial(failure))
  except BaseException: pass
  try: sys.stderr.write(json.dumps(failure,sort_keys=True)+"\n");sys.stderr.flush()
  except BaseException: pass
  raise
