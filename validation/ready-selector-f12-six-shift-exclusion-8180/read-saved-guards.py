# SPDX-License-Identifier: MIT
# New saved-data reader only. Does not import or call any project method.
import hashlib,json,os,pathlib,stat
PINS=[
  [
    "object",
    "/tmp/heptakernel-8180-f12-suffix-decode-k-02/inputs/stack-object.data",
    73120,
    "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  ],
  [
    "source",
    "/tmp/heptakernel-8180-f12-suffix-decode-k-02/inputs/stack-source.hepta",
    85613,
    "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "d4de068775008199b30699cd89f756220d5b8f6a"
  ],
  [
    "prefix",
    "/tmp/heptakernel-8180-f12-suffix-decode-k-02/inputs/prefix-decoded-report.json",
    2384272,
    "7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378",
    "9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
  ],
  [
    "suffix",
    "/tmp/heptakernel-8180-f12-suffix-decode-k-02/data-01/suffix-decoded-report.json",
    780468,
    "0ea56972e318a3508401393cdd98e06a5ff7fea05e5306aa167fa2d2b1053861",
    "41bd52e64be6e57bed3a7c5638d7fb197ed90bf8"
  ],
  [
    "execution",
    "/workspace/scratch/8180d1087e74/f12-six-shift-independent-l-01/inputs/suffix-original-execution.json",
    9327,
    "e4e0e7d9de7defab55ae3aeb8b8890c0ab5a754013d5f7e4321a826625aa6d24",
    "272e4c3f28c7a9cd9192352c104afdb006114463"
  ],
  [
    "stdout",
    "/tmp/heptakernel-8180-f12-suffix-decode-k-02/data-01.stdout",
    1307,
    "83a57b01d6adbf8506a4cdda5fb107ecbbd8d49914e98533e2a1b7f79ce8c0b7",
    "b676b84ee70ecc21ffca7865c8f322a3daf752da"
  ],
  [
    "stderr",
    "/tmp/heptakernel-8180-f12-suffix-decode-k-02/data-01.stderr",
    0,
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  ]
]
OUT=pathlib.Path("/workspace/scratch/8180d1087e74/f12-six-shift-independent-l-01/readback-01")
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(("blob "+str(len(b))+"\0").encode()+b).hexdigest()}
def read(row):
 role,path,size,sha,git=row
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd);assert stat.S_ISREG(a.st_mode) and a.st_size==size
  data=b""
  while len(data)<=size:
   q=os.read(fd,min(65536,size+1-len(data)))
   if not q:break
   data+=q
  z=os.fstat(fd);assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns)
 finally:os.close(fd)
 assert ident(data)=={"bytes":size,"sha256":sha,"git_blob":git}
 return data
def parse(b):
 def pairs(items):
  out={}
  for k,v in items:
   assert k not in out;out[k]=v
  return out
 def bad(x):raise ValueError(x)
 return json.loads(b,object_pairs_hook=pairs,parse_constant=bad)
raw={r[0]:read(r) for r in PINS}
p,s,e,o=[parse(raw[k]) for k in ["prefix","suffix","execution","stdout"]]
assert p["method"]["git_blob"]=="e50502bd71132f7e8d4d973bb912dc99105fb20c"
assert s["method"]["git_blob"]=="c225159382f26028c93b974d06a973c92960ded1"
assert e["launch"]["source"]==s["method"]
assert e["report"]["bytes"]==len(raw["suffix"]) and e["report"]["sha256"]==ident(raw["suffix"])["sha256"] and e["report"]["git_blob"]==ident(raw["suffix"])["git_blob"]
assert o["report"]==ident(raw["suffix"]) and e["stdout"]["text"].encode()==raw["stdout"] and e["stderr"]["text"]=="" and raw["stderr"]==b""
assert e["original_initial"]==e["original_terminal"] and e["original_terminal"]["chunk_id"]=="26e5b0" and e["original_terminal"]["exit_code"]==0 and e["session"] is None
assert e["new_decoder_calls"]==1 and e["old_decoder_calls"]==e["target_calls"]==0 and e["readback_failure_marker_absent"] is True
assert not pathlib.Path("/tmp/heptakernel-8180-f12-suffix-decode-k-02/data-01/failure.json").exists()
assert p["complete_postreads_equal"] is True and s["complete_postreads_equal"] is True
for r in [p,s]:
 assert r["inputs"]["object"]==ident(raw["object"]) and r["inputs"]["source"]==ident(raw["source"])
rows=[r for r in p["instructions"] if r["prefix"]=="f12"]+s["instructions"]
assert len(rows)==505
at=22013
for r in rows:
 assert type(r["text_offset"]) is int and r["text_offset"]==at and r["next_offset"]==at+r["size"]
 b=bytes.fromhex(r["raw_hex"]);assert len(b)==r["size"] and 1<=len(b)<=15 and raw["object"][64+at:64+r["next_offset"]]==b
 at=r["next_offset"]
assert at==25073
src=raw["source"];begin=src.index(b"fn f12(");end=src.index(b"\nend\n",begin)+5;f=src[begin:end]
assert ident(f)=={"bytes":3613,"sha256":"5ca9990d135a3eac720a5374914cbd2d53f4fcf0c44ad8f63a4547b3b70509f8","git_blob":"d2ca96708288209b36773c066e6fdb644f098555"}
expected=[(22911,"shr",-544,-592),(23184,"shl",-656,-736),(23311,"shr",-800,-816),(24490,"shl",-1312,-1344),(24762,"shl",-1472,-1520),(24794,"shl",-1472,-1536)]
windows=[]
for trap,direction,countslot,resultslot in expected:
 i=next(i for i,r in enumerate(rows) if r["text_offset"]==trap)
 w=rows[i-4:i+3];v,l,c,j,u,h,t=w
 assert c["raw_hex"]=="4883f940" and c["mnemonic"]=="cmp" and c["operands"][0]["name"]=="rcx" and c["operands"][0]["width"]==64 and c["operands"][1]["effective_value"]==64
 assert j["raw_hex"]=="7202" and j["control"]["target"]==h["text_offset"] and j["control"]["fallthrough"]==trap and j["flags"]["read"]==["CF"]
 assert u["raw_hex"]=="0f0b" and u["control"]["trap"]=="#UD" and h["mnemonic"]==direction and h["operands"][1]["name"]=="cl"
 assert l["operands"][0]["name"]=="rcx" and l["operands"][1]["displacement"]==countslot and t["operands"][0]["displacement"]==resultslot
 assert all(w[k]["next_offset"]==w[k+1]["text_offset"] for k in range(6))
 windows.append({"UD2":trap,"CMP":c["text_offset"],"JB":j["text_offset"],"shift":h["text_offset"],"direction":direction,"count_qword":countslot,"result_qword":resultslot,"complete_saved_rows":w})
assert all(read(r)==raw[r[0]] for r in PINS)
result={"schema":"heptakernel.f12-six-shifts-saved-data-readback.v1","status":"FIXED_ORIGINAL_SUFFIX_AND_SIX_GUARD_WINDOWS_BOUND","inputs":{k:ident(v) for k,v in raw.items()},"original_decoder_terminal":"26e5b0","complete_f12_raw_rows_joined":505,"function":ident(f),"windows":windows,"postreads_equal":True,"source_to_machine_path_semantics":"Pending new original relation result; this reader does not establish it.","new_decoder_or_proof_calls":0,"target_calls":0}
data=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode();assert len(data)<131072
OUT.mkdir(mode=0o700)
fd=os.open(OUT/"guard-readback.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
try:
 with os.fdopen(fd,"wb") as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
except:raise
assert (OUT/"guard-readback.json").read_bytes()==data
print(json.dumps({"status":result["status"],"report":ident(data),"six_windows":len(windows),"complete_raw_rows":505,"postreads_equal":True,"target_calls":0},sort_keys=True))
