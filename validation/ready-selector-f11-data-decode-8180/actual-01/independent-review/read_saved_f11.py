import hashlib,json,os,stat
from pathlib import Path
PINS=json.loads("{\"object\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/stack-object.data\",\"bytes\":73120,\"sha256\":\"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469\",\"git_blob\":\"ee8035b0ebab314f02a2bfa7f262f80721dd24bd\"},\"disassembly\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/disassembly.stdout\",\"bytes\":656037,\"sha256\":\"d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4\",\"git_blob\":\"7ff647b8a6260fb63f47725ada246aca29d72e99\"},\"source\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/stack-source.hepta\",\"bytes\":85613,\"sha256\":\"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5\",\"git_blob\":\"d4de068775008199b30699cd89f756220d5b8f6a\"},\"stack\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/stack-delta-report.json\",\"bytes\":108866,\"sha256\":\"8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160\",\"git_blob\":\"c560f0bc36d1ed51f97310b8948f8129234fa485\"},\"baseline\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/inputs/c225-decoder-source.py.txt\",\"bytes\":65405,\"sha256\":\"57823e6f38c9f1e73539fd8485cf0fced7580463f7f3b4dbbbeae263aa7e3f3d\",\"git_blob\":\"c225159382f26028c93b974d06a973c92960ded1\"},\"method\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/decode_ready_f11.py\",\"bytes\":60763,\"sha256\":\"9dfcb1ba2da3b8aa769245b05dc61f8aadcd84f25077565c4fec213ac096933d\",\"git_blob\":\"c7ef7a67c520923963621590a006937a3cc18cc8\"},\"report\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/data-01/f11-decoded-report.json\",\"bytes\":1119459,\"sha256\":\"e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812\",\"git_blob\":\"8b58ec397e5e4be45fb1469dbef28a812cda8928\"},\"stdout\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/decode-01.stdout\",\"bytes\":1272,\"sha256\":\"5fe4a52b233dfdd9f80d671d578d64aca1c5f130f825ec29a4b65f904e23b619\",\"git_blob\":\"7248325cbfdb0c50bc14f39eef848fbc23e74f0f\"},\"stderr\":{\"path\":\"/tmp/heptakernel-8180-f11-full-decode-r-01/decode-01.stderr\",\"bytes\":0,\"sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"git_blob\":\"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391\"},\"original\":{\"bytes\":14889,\"git_blob\":\"57153152d32e6a99458e7fcafa4c3374e9b594d4\",\"path\":\"/workspace/scratch/8180d1087e74/f11-decoder-independent-l-01/inputs/original-execution.json\",\"sha256\":\"e61d9874166f78cb55d2ca560cadf539e6d577f6ff63635d67276e8a003a68c9\"},\"launch\":{\"bytes\":4364,\"git_blob\":\"7b8b657939fd55a530e25f804f5013dd1cfdd96c\",\"path\":\"/workspace/scratch/8180d1087e74/f11-decoder-independent-l-01/inputs/frozen-launch.json\",\"sha256\":\"d78ea0f187164afd3cb074038b54ac3e36427cc2509cdaf60ddae929ab51e393\"}}")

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
r=json.loads(raw["report"]);o=json.loads(raw["original"]);launch=json.loads(raw["launch"]);summary=json.loads(raw["stdout"])
require(r["method"]==ids["method"] and r["inputs"]=={k:ids[k] for k in ("object","disassembly","source","stack","baseline")},"report input pins")
require(o["original_initial"]==o["original_terminal"] and o["original_terminal"]["chunk_id"]=="2198e4" and o["original_terminal"]["exit_code"]==0 and o["session"] is None and o["new_decoder_invocations"]==1,"original one invocation")
require(o["launch"]["cmd"]==launch["command"] and o["source"]==ids["method"] and o["frozen_launch_git_blob"]==ids["launch"]["git_blob"],"original frozen launch")
require(triple(o["report"])==ids["report"] and o["failure_marker_absent_after_terminal"] is True and o["successful_original_exit"] is True,"original report success custody")
for name in ("stdout","stderr"):require(triple(o[name])==ids[name] and o[name]["text"].encode()==raw[name],"complete original stream")
require(raw["stderr"]==b"" and summary["report"]==ids["report"] and summary["scope"]==r["scope"],"whole summary")
require(not Path(PINS["report"]["path"]).with_name("failure.json").exists(),"no present failure")
text=raw["object"][64:64+72470]
require(ident(text)==triple(r["text_section"]) and ident(text[18083:20002])==r["interval"]["identity"],"text/slice identities")
start=raw["source"].index(b"fn f11(");end=raw["source"].index(b"\nend\n",start)+5
require(start==22640 and ident(raw["source"][start:end])==r["source_binding"]["whole_function_identity"],"full source body")
rows=r["instructions"];joins=r["independent_saved_listing_join"];require(len(rows)==len(joins)==334,"complete records")
lines=raw["disassembly"].decode().splitlines(keepends=True);counts={}
for line in lines:counts[line]=counts.get(line,0)+1
cursor=18083
for x,j in zip(rows,joins):
 b=bytes.fromhex(x["raw_hex"]);at=x["text_offset"]
 require(at==cursor and x["next_offset"]==at+len(b) and x["size"]==len(b)>0 and x["function"]=="f11" and b==text[at:at+len(b)],"complete raw cover")
 line=j["original_line_with_newline"];p=line.rstrip("\n").split("\t")
 require(counts.get(line)==1 and len(p)==3 and int(p[0].strip().rstrip(":"),16)==at==j["text_offset"] and bytes.fromhex(p[1])==b,"original listing line raw")
 require(j["original_line"]==line.rstrip("\n") and j["historical_normalized"]==j["new_independent_projection"] and j["any_listing_operand_transformed"] is False and j["raw_framing_and_effective_operands_match"] is True,"exact integer operand/listing data")
 cursor+=len(b)
require(cursor==20002 and r["complete_postreads_equal"] is True and all(v is False for v in r["scope"].values()),"complete range and limited scope")
for role,pin in PINS.items():require(read(pin["path"])==raw[role],"whole postread "+role)
print(json.dumps({"status":"SAVED_WHOLE_BYTES_RAW_LISTING_ORIGINAL_RECORD_PASS","inputs":ids,"whole_input_bytes":sum(x["bytes"] for x in ids.values()),"complete_raw_and_listing_rows":334,"function_bytes":1919,"all_postreads_equal":True,"original_terminal":o["original_terminal"],"failure_absent":True,"exact_integer_JSON_operands_compared":True,"producer_or_target_calls":0},sort_keys=True))
