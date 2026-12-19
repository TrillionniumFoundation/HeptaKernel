import hashlib,json,os,stat
from pathlib import Path
PINS=json.loads("{\"object\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/stack-object.data\",\"bytes\":73120,\"sha256\":\"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469\",\"git_blob\":\"ee8035b0ebab314f02a2bfa7f262f80721dd24bd\"},\"disassembly\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/disassembly.stdout\",\"bytes\":656037,\"sha256\":\"d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4\",\"git_blob\":\"7ff647b8a6260fb63f47725ada246aca29d72e99\"},\"source\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/stack-source.hepta\",\"bytes\":85613,\"sha256\":\"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5\",\"git_blob\":\"d4de068775008199b30699cd89f756220d5b8f6a\"},\"stack\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/stack-delta-report.json\",\"bytes\":108866,\"sha256\":\"8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160\",\"git_blob\":\"c560f0bc36d1ed51f97310b8948f8129234fa485\"},\"baseline\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/c225-decoder-source.py.txt\",\"bytes\":65405,\"sha256\":\"57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d\",\"git_blob\":\"c225159382f26028c93b974d06a973c92960ded1\"},\"method\":{\"path\":\"/tmp/heptakernel-8180-f10-raw-source-root-01/decode_ready_f10.py\",\"bytes\":60024,\"git_blob\":\"de1e97e3b1fa99728483579e36dfa94a46f70405\",\"sha256\":\"bc76e5e6dd4c61c8c92de90204fcd86b2217692fd2dce3ca3e2f18c3098fc555\"},\"report\":{\"path\":\"/tmp/heptakernel-8180-f10-raw-source-root-01/data-01/f10-decoded-report.json\",\"bytes\":1528942,\"sha256\":\"210ce174a33485a8f7f8e65516a07113484e41212cdc414d7e30fc384924537f\",\"git_blob\":\"9ae015fd96a3c5c2d32047afc89cd28135b1e7f1\"},\"stdout\":{\"path\":\"/tmp/heptakernel-8180-f10-raw-source-root-01/decode-01.stdout\",\"bytes\":1245,\"sha256\":\"cbb98ad28bdb0044bd37c5f2a8ca54f9b975d13083b3ecd189f904715d88441a\",\"git_blob\":\"b171b7457fe7ffbf4b18f2c2eac5fa4e2db4c450\"},\"stderr\":{\"path\":\"/tmp/heptakernel-8180-f10-raw-source-root-01/decode-01.stderr\",\"bytes\":0,\"sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"git_blob\":\"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391\"},\"original\":{\"path\":\"/workspace/scratch/8180d1087e74/f10-decoder-independent-l-01/inputs/original-execution.json\",\"bytes\":28789,\"sha256\":\"b3437f3a0b5974dd271535b63d97bba4f786a7d101d9a6f1fd1ffce8bba657aa\",\"git_blob\":\"3878f8d5d641ad98865347a889b92051b4ac7a09\"},\"recipe\":{\"path\":\"/workspace/scratch/8180d1087e74/f10-decoder-independent-l-01/inputs/frozen-recipe.json\",\"bytes\":4262,\"sha256\":\"27ec1f684c18ecb415d1309786845d77ce5416e672fee55adedae14f836837f8\",\"git_blob\":\"c921d384030cb498d2106822a10be089ebb90ae7\"}}")

def require(value,label):
 if not value: raise ValueError(label)
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(("blob "+str(len(b))+"\0").encode()+b).hexdigest()}
def triple(x): return {k:x[k] for k in ("bytes","sha256","git_blob")}
def read(p):
 before=os.stat(p,follow_symlinks=False);require(stat.S_ISREG(before.st_mode) and before.st_size<=2097152,"bounded regular file")
 with open(p,"rb") as f:b=f.read(2097153)
 after=os.stat(p,follow_symlinks=False)
 require(len(b)<=2097152 and (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"stable full read")
 return b
raw={};ids={}
for role,pin in PINS.items():
 raw[role]=read(pin["path"]);ids[role]=ident(raw[role]);require(ids[role]==triple(pin),"identity "+role)
r=json.loads(raw["report"]);o=json.loads(raw["original"]);recipe=json.loads(raw["recipe"]);summary=json.loads(raw["stdout"])
require(r["method"]==ids["method"] and r["inputs"]=={k:ids[k] for k in ("object","disassembly","source","stack","baseline")},"report input pins")
require(o["original_initial"]==o["original_terminal"] and o["original_terminal"]["chunk_id"]=="bf6ade" and o["original_terminal"]["exit_code"]==0 and o["session"] is None and o["new_decoder_invocations"]==1,"original one invocation")
require(o["launch"]==recipe and o["source"]==ids["method"] and o["frozen_recipe"]==ids["recipe"],"original frozen recipe")
require(triple(o["report"])==ids["report"] and o["failure_marker_absent_after_terminal"] is True,"original report success custody")
for name in ("stdout","stderr"):require(triple(o[name])==ids[name] and o[name]["text"].encode()==raw[name],"complete original stream")
require(raw["stderr"]==b"" and summary["report"]==ids["report"] and summary["scope"]==r["scope"],"whole summary")
require(not Path(PINS["report"]["path"]).with_name("failure.json").exists(),"no present failure")
text=raw["object"][64:64+72470]
require(ident(text)==triple(r["text_section"]) and ident(text[25073:27612])==r["interval"]["identity"],"text/slice identities")
start=raw["source"].index(b"fn f10(");end=raw["source"].index(b"\nend\n",start)+5
require(start==30968 and ident(raw["source"][start:end])==r["source_binding"]["whole_function_identity"],"full source body")
rows=r["instructions"];joins=r["independent_saved_listing_join"];require(len(rows)==len(joins)==400,"complete records")
lines=raw["disassembly"].decode().splitlines(keepends=True);counts={}
for line in lines:counts[line]=counts.get(line,0)+1
cursor=25073
for x,j in zip(rows,joins):
 b=bytes.fromhex(x["raw_hex"]);at=x["text_offset"]
 require(at==cursor and x["next_offset"]==at+len(b) and x["size"]==len(b)>0 and x["function"]=="f10" and b==text[at:at+len(b)],"complete raw cover")
 line=j["original_line_with_newline"];p=line.rstrip("\n").split("\t")
 require(counts.get(line)==1 and len(p)==3 and int(p[0].strip().rstrip(":"),16)==at==j["text_offset"],"unique original listing line")
 require(j["original_line"]==line.rstrip("\n") and j["raw_framing_and_effective_operands_match"] is True,"listing structure")
 old=bytes.fromhex(p[1])
 if at==27047:
  patch=j["frozen_rel32_patch"]
  require(old.hex()=="e876e4ffff" and b.hex()=="e839a90000" and j["any_listing_operand_transformed"] is True,"one fixed historical CALL replacement")
  require(at+5+int.from_bytes(old[1:],"little",signed=True)==20002 and at+5+int.from_bytes(b[1:],"little",signed=True)==70373,"signed old/new CALL targets")
  require(j["historical_normalized"]=={"mnemonic":"call","operands":[{"kind":"relative_target","text_offset":20002}]} and j["new_independent_projection"]==j["current_normalized"]=={"mnemonic":"call","operands":[{"kind":"relative_target","text_offset":70373}]},"precise CALL projection")
  require(patch=={"argument_types":["u64","u64","u64"],"block":"preempt","caller":"f10","new_displacement":43321,"new_instruction_hex":"e839a90000","new_target_address":70373,"new_target_name":"f38","object_operand_offset":27112,"old_displacement":-7050,"old_instruction_hex":"e876e4ffff","old_target_address":20002,"old_target_name":"f13","operand_bytes":4,"return_type":"u64","text_call_address":27047},"entire saved patch")
 else:
  require(old==b and j["historical_normalized"]==j["new_independent_projection"]==j["current_normalized"] and j["any_listing_operand_transformed"] is False and j["frozen_rel32_patch"] is None,"all other whole raw and exact integer operands unchanged")
 cursor+=len(b)
require(cursor==27612 and r["complete_postreads_equal"] is True and all(v is False for v in r["scope"].values()),"complete range and limited scope")
transport=o["report_transport"]
require(transport["producer_reexecutions"]==0 and transport["complete_reassembled_identity"]==ids["report"] and transport["complete_raw_bytes_preserved"] is True,"transport custody scope")
capture=transport["initial_tool_capture"];desc=capture["lossless_output_representation"]
require(capture["chunk_id"]=="8f58be" and capture["exit_code"]==0 and desc["report"]==ids["report"] and desc["prefix_byte_count"]==desc["suffix_byte_count"]==524288 and desc["inserted_literal"]=="\n... 480366 bytes omitted ...\n","preserved truncated display")
display=raw["report"][:524288]+desc["inserted_literal"].encode()+raw["report"][-524288:]
require(ident(display)==capture["complete_output_identity"],"entire original truncated display reconstructed")
parts=[]
for item,want in zip(transport["complete_slice_reads"],[("35cd04",0,800000),("24e709",800000,1528942)]):
 t=item["tool"];d=t["lossless_output_representation"]
 require(t["chunk_id"]==want[0] and t["exit_code"]==0 and d["start"]==want[1] and d["end"]==want[2] and d["report"]==ids["report"],"original exact slice record")
 part=raw["report"][d["start"]:d["end"]];require(ident(part)==t["complete_output_identity"],"entire original slice identity");parts.append(part)
require(len(transport["complete_slice_reads"])==2 and b"".join(parts)==raw["report"],"two original slices form whole report")
for role,pin in PINS.items():require(read(pin["path"])==raw[role],"whole postread "+role)
print(json.dumps({"status":"SAVED_WHOLE_BYTES_RAW_LISTING_ORIGINAL_RECORD_PASS","inputs":ids,"whole_input_bytes":sum(x["bytes"] for x in ids.values()),"complete_raw_and_listing_rows":400,"function_bytes":2539,"fixed_historical_CALL_operand_transforms":1,"original_truncated_display_and_two_complete_slice_identities_verified":True,"all_postreads_equal":True,"original_terminal":o["original_terminal"],"failure_absent":True,"exact_integer_JSON_operands_compared":True,"producer_or_target_calls":0},sort_keys=True))
