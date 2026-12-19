#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join fixed saved prefix proof, flags and byte records. No producer is invoked."""
import argparse
import hashlib
import json
import os
import stat
import sys
import traceback

PINS = {
 "proof": {"bytes":7703042,"git_blob":"21563850f32bf3bbdbd48a79600ffd236bc3a2af","sha256":"feb1a215d78a3763f034d4bc5fb975accf6aa5716aca9234f368460705aabdf2"},
 "flags": {"bytes":1501759,"git_blob":"82e3a0ca07dc4e7b2d60d7d01357763ab391f3d6","sha256":"a1d40408ef5f2a2dd11b708c5c999464ee3c68e84832fd872fcd990e43cdc8a6"},
 "decoder": {"bytes":2384272,"git_blob":"9539d9afa5e2c395fa8d4f2f7863892bdcb3f520","sha256":"7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378"}
}
ROOT = "/tmp/heptakernel-8180-prefix-evidence-root-01"
RROOT = "/tmp/heptakernel-8180-caller-prefix-proof-r-01"
INPUT_NAMES = {
 "self":"observe-prefix-proof-once.mjs", "checker":"prove-prefix-relations.mjs",
 "source":"inputs/stack-source.hepta", "object":"inputs/stack-object.data",
 "decoder":"inputs/prefix-decoded-report.json", "decoder_source":"inputs/decode-caller-prefixes.py",
 "scope":"inputs/prefix-scope-hint.json", "decoder_executions":"inputs/decoder-original-executions.json",
 "decoder_stdout":"inputs/decoder.stdout", "decoder_stderr":"inputs/decoder.stderr"
}
COVERAGE = {"architectural_trap":"architectural_terminal",
 "callee_interface_not_followed":"callee_outside_decoded_prefix",
 "normal_return_continuation_not_followed":"boundary_exit",
 "within_prefix":"within_decoded_prefix",
 "outside_prefix_source_interface":"boundary_exit"}
def need(ok, message):
 if not ok:
  raise ValueError(message)
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
         "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()}
def read_whole(filename, pin, cap=16777216):
 need(os.path.isabs(filename) and os.path.normpath(filename)==filename, "absolute normalized input")
 fd=os.open(filename,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  before=os.fstat(fd)
  need(stat.S_ISREG(before.st_mode) and 0<=before.st_size<=cap,"bounded regular input")
  chunks=[]
  total=0
  while True:
   part=os.read(fd,min(65536,cap+1-total))
   if not part:
    break
   chunks.append(part)
   total+=len(part)
   need(total<=cap,"whole read bound")
  after=os.fstat(fd)
  raw=b"".join(chunks)
  fields=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode)
  need(fields(before)==fields(after) and total==before.st_size,"stable whole input")
  got=identity(raw)
  if pin is not None:
   need(all(got[k]==pin[k] for k in ("bytes","sha256","git_blob")),"whole input identity")
  return raw,got
 finally:
  os.close(fd)
def unique_object(pairs):
 out={}
 for key,value in pairs:
  need(key not in out,"duplicate JSON key")
  out[key]=value
 return out
def reject_number(value):
 raise ValueError("noninteger JSON token")
def parsed(raw):
 return json.loads(raw.decode("ascii"),object_pairs_hook=unique_object,
                   parse_int=int,parse_float=reject_number,parse_constant=reject_number)
def normalized_op(mnemonic):
 if mnemonic=="movabs": return "mov"
 if mnemonic=="movzbl": return "movzx"
 if mnemonic in ("setb","setbe","sete","setne"): return "setcc"
 if mnemonic in ("jb","je"): return "jcc"
 return mnemonic
def encoded(obj):
 return (json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode("ascii")
def write_new(filename, raw):
 need(len(raw)<=4194304,"bounded new output")
 fd=os.open(filename,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
 try:
  done=0
  while done<len(raw):
   n=os.write(fd,raw[done:]); need(n>0,"short output write"); done+=n
  os.fsync(fd)
 finally:
  os.close(fd)
 need(read_whole(filename,identity(raw),4194304)[0]==raw,"complete output readback")
 return identity(raw)
def join(proof,flags,decoder):
 need(proof["status"]=="CONDITIONAL_FIXED_PREFIX_ENTRY_TO_CALL_REFINEMENT_PASS","proof status")
 need(flags["status"]=="ALL_REACHABLE_CF_ZF_READS_MUST_DEFINED","flags status")
 need(decoder["status"]=="FIXED_PREFIX_RAW_DECODE_AND_EXPLICIT_LISTING_JOIN_PASS","decoder status")
 need(flags["method"]["git_blob"]=="41b7c655912c0cc88f907cf143a74074ddc0520b","flags method")
 need(flags["decoded_report"]==PINS["decoder"],"flags exact decoded report")
 need(proof["observer"]["inputs"]["checker"]["git_blob"]=="413f5f0252b0c37bcb11cb40bba01771b78c9689","proof method")
 need(proof["observer"]["inputs"]["self"]["git_blob"]=="257360a45081ab54ce749e6f8efa9298fe1f77ab","proof observer")
 need(all(proof["observer"]["inputs"]["decoder"][k]==PINS["decoder"][k] for k in PINS["decoder"]),"proof exact decoded report")
 need(proof["observer"]["inputs"]["source"]["git_blob"]==decoder["inputs"]["source"]["git_blob"]=="d4de068775008199b30699cd89f756220d5b8f6a","whole HIA identity")
 need(proof["observer"]["inputs"]["object"]["git_blob"]==decoder["inputs"]["object"]["git_blob"]=="ee8035b0ebab314f02a2bfa7f262f80721dd24bd","whole object identity")
 rows={r["text_offset"]:r for r in decoder["instructions"]}
 need(len(rows)==760 and sum(r["size"] for r in rows.values())==4675,"whole decoder records")
 seen=set(); rebuilt_reads=[]; local_paths=0; trace_occurrences=0; block_count=0
 def trace_row(t):
  nonlocal trace_occurrences
  d=rows[t["offset"]]
  need(t["end"]==d["next_offset"] and t["op"]==normalized_op(d["mnemonic"]),"trace opcode and extent")
  seen.add(t["offset"]); trace_occurrences+=1
 for f in proof["functions"]:
  name=f["name"]
  need(name in ("f12","f10","f31"),"selected function")
  for t in f["entry"]["trace"]:
   trace_row(t); need(not t["flags_read"],"no prologue flag read")
  for b in f["blocks"]:
   block_count+=1
   for path_index,path in enumerate(b["machine_paths"]):
    local_paths+=1
    for t in path["trace"]:
     trace_row(t)
     for event in t["flags_read"]:
      need(event["flag"] in rows[t["offset"]]["flags"]["read"],"actual decoded flag consumer")
      rebuilt_reads.append({"function":name,"block":b["name"],"path":path_index,
        "instruction":t["offset"],"flag":event["flag"],"writer":event["writer"],"value":event["value"]})
 need(seen==set(rows) and block_count==12 and local_paths==30,"complete traces and source block inventory")
 need(rebuilt_reads==proof["flags_read_relations"] and len(rebuilt_reads)==118,"complete per-path flag expression inventory")
 expected_edges={(r["prefix"],e["from"],str(e["to"]),e["coverage"])
                 for r in flags["prefixes"] for e in r["independently_reconstructed_edges"]}
 actual_edges={(e["prefix"],e["from"],str(e["to"]),COVERAGE[e["coverage"]])
               for e in proof["complete_CFG_edges"]}
 decoded_edges={(p["name"],e["from"],str(e["to"]),e["coverage"])
                for p in decoder["graph"]["prefixes"] for e in p["edges"]}
 need(expected_edges==actual_edges==decoded_edges and len(actual_edges)==781,"all three complete CFG edge sets")
 consumers={}
 for prefix in flags["prefixes"]:
  for c in prefix["consumers"]:
   key=(c["prefix"],c["offset"],c["flag"])
   need(key not in consumers and c["must_defined"] is True and c["backward_origin_search_equals_forward"] is True,"independent must-defined consumer")
   need(c["origins"] and all(o["is_defined"] is True and o["flag"]==c["flag"] for o in c["origins"]),"all origins defined")
   consumers[key]=c
 need(len(consumers)==46 and len({(x[0],x[1]) for x in consumers})==43,"complete independent consumer inventory")
 used={}; matched=[]
 for event in rebuilt_reads:
  key=(event["function"],event["instruction"],event["flag"])
  need(key in consumers,"all modeled reads have independent consumer")
  c=consumers[key]
  writers={o["writer_offset"] for o in c["origins"]}
  need(event["writer"] in writers,"local symbolic writer belongs to independent may-origin set")
  need(rows[event["writer"]]["prefix"]==event["function"],"writer stays in same prefix")
  used.setdefault(key,set()).add(event["writer"])
  matched.append({k:event[k] for k in ("function","block","path","instruction","flag","writer")})
 need(set(used)==set(consumers),"no independent consumer omitted by block proof")
 need(all(used[key]=={o["writer_offset"] for o in c["origins"]} for key,c in consumers.items()),"complete writer sets equal")
 return {"schema":"heptakernel.ready-caller-prefix-proof-flags-join.v1",
  "status":"FIXED_PREFIX_PROOF_FLAGS_AND_BYTE_RECORDS_AGREE",
  "counts":{"instructions":760,"bytes":4675,"HIA_blocks":block_count,"local_paths":local_paths,
   "trace_instruction_occurrences":trace_occurrences,"CFG_edges":781,"consumer_sites":43,
   "consumer_flag_pairs":46,"path_flag_read_occurrences":len(matched)},
  "every_raw_instruction_covered":True,"complete_CFG_sets_equal":True,
  "complete_local_flag_expressions_reconstructed_from_saved_traces":True,
  "independent_forward_backward_writer_sets_equal_local_symbolic_writers":True,
  "matched_path_reads":matched,
  "arithmetic_reproved":False,
  "scope":"Whole saved byte/proof/flags records and their interfaces. No source, proof, decoder, flags producer or target is invoked. Existing conditional arithmetic and memory premises remain required."}
def run(args):
 source_raw,source_id=read_whole(os.path.abspath(__file__),None,131072)
 data={}; receipts={}
 for role in ("proof","flags","decoder"):
  raw,pin=read_whole(os.path.abspath(getattr(args,role)),PINS[role])
  data[role]=parsed(raw); receipts[role]=pin
 result=join(data["proof"],data["flags"],data["decoder"])
 inherited=data["proof"]["observer"]["inputs"]
 need(set(inherited)==set(INPUT_NAMES),"ten original proof input receipts")
 original_inputs=[]
 for role,relative in INPUT_NAMES.items():
  receipt=inherited[role]
  filename=os.path.join(RROOT,relative)
  need(receipt["path"]==filename and receipt["complete_postread_equal"] is True,"fixed original input path and record")
  _,pin=read_whole(filename,receipt,4194304)
  original_inputs.append({"role":role,**pin})
 for role in ("proof","flags","decoder"):
  read_whole(os.path.abspath(getattr(args,role)),PINS[role])
 need(read_whole(os.path.abspath(__file__),source_id,131072)[0]==source_raw,"source postread")
 result.update({"method":source_id,"inputs":receipts,"ten_original_proof_inputs_current_whole_readback":original_inputs,
  "complete_postreads_equal":True,"requires_original_process_exit_zero":True,
  "original_producer_terminals_required_separately":{"proof":"c35a3c","flags":"0dc835","decoder":"86dba1"},
  "actions":{"producer_or_project_method_invocations":0,"compiler_calls":0,"target_calls":0,"guest_calls":0},
  "whole_system_gates_closed":0})
 out=write_new(os.path.join(args.output,"joined-report.json"),encoded(result))
 print(json.dumps({"status":result["status"],"report":out,"counts":result["counts"],"target_calls":0},sort_keys=True))
def main():
 need(sys.implementation.name=="cpython" and sys.platform=="linux" and sys.flags.isolated==1 and sys.flags.no_site==1 and sys.flags.dont_write_bytecode==1 and sys.flags.optimize==0,"CPython -I -S -B")
 p=argparse.ArgumentParser(description=__doc__)
 for role in ("proof","flags","decoder","output"): p.add_argument("--"+role,required=True)
 args=p.parse_args()
 args.output=os.path.abspath(args.output)
 need(args.output==os.path.join(ROOT,"data-01"),"one fresh output scope")
 os.mkdir(args.output,0o700)
 try:
  run(args)
  return 0
 except BaseException as error:
  failure={"status":"FIXED_PREFIX_JOIN_FAILED","error":str(error),"traceback":traceback.format_exc(),"target_calls":0,"any_success_file_not_authoritative":True}
  try: write_new(os.path.join(args.output,"failure.json"),encoded(failure))
  except BaseException: pass
  traceback.print_exc(file=sys.stderr)
  return 1
if __name__=="__main__":
 sys.exit(main())
