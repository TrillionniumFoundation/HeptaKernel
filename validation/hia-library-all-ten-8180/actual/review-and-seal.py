import base64,gzip,hashlib,io,json,stat,struct,tarfile
from pathlib import Path
ROOT=Path("/tmp/heptakernel-hia-primary-all-ten-8180-01")
SEAL=Path("/tmp/heptakernel-hia-primary-all-ten-seal-8180-01")
REPORT_ID=json.loads("{\"bytes\":53766,\"sha256\":\"af4922863ecbb7bd6460e380310f239c173f6ffc592e019a81fb0214d9d62c0b\",\"git_blob\":\"b44f62a8a564ecf8a2b66fee20e2074b6ede0766\"}")
RECEIPT="{\n  \"schema\": \"heptakernel.primary-all-ten-original-execution.v1\",\n  \"plan_commit\": \"fbac1b951db04862d72d22fd5c8e7be6b3c369a5\",\n  \"request_blob\": \"e35a6d45692b41f762e8986ebda0f7285c671efb\",\n  \"invocation\": {\n    \"argv\": [\n      \"/usr/bin/make\",\n      \"-f\",\n      \"tools/hia_libraries.mk\",\n      \"hia-libraries\",\n      \"PYTHON=/usr/bin/python3.13\",\n      \"HIA_LIBRARY_MANIFEST=compatibility/hia-library-components.json\",\n      \"HIA_LIBRARY_COMPILER=/tmp/heptakernel-qualification-recovered-8180-01/original49/ordinary/compiler-rebuilt-2\",\n      \"HIA_LIBRARY_COMPILER_SHA256=58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4\",\n      \"HIA_LIBRARY_OUTPUT=/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01\",\n      \"HIA_LIBRARY_COMPONENTS=all\"\n    ],\n    \"cmd\": \"/usr/bin/make -f tools/hia_libraries.mk hia-libraries PYTHON=/usr/bin/python3.13 HIA_LIBRARY_MANIFEST=compatibility/hia-library-components.json HIA_LIBRARY_COMPILER=/tmp/heptakernel-qualification-recovered-8180-01/original49/ordinary/compiler-rebuilt-2 HIA_LIBRARY_COMPILER_SHA256=58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4 HIA_LIBRARY_OUTPUT=/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01 HIA_LIBRARY_COMPONENTS=all\",\n    \"workdir\": \"/tmp/heptakernel-hia-primary-all-ten-8180-01/repo\",\n    \"shell\": \"/usr/bin/bash\",\n    \"login\": false,\n    \"yield_time_ms\": 1000,\n    \"max_output_tokens\": 10000\n  },\n  \"original_execution\": {\n    \"chunk_id\": \"15c104\",\n    \"wall_time_seconds\": 0.494523879,\n    \"exit_code\": 0,\n    \"original_token_count\": 728,\n    \"output\": \"/usr/bin/python3.13 -I -S -B tools/build_hia_libraries.py \\\\\\n\\t--manifest \\\"$HIA_LIBRARY_MANIFEST\\\" \\\\\\n\\t--compiler \\\"$HIA_LIBRARY_COMPILER\\\" \\\\\\n\\t--compiler-sha256 \\\"$HIA_LIBRARY_COMPILER_SHA256\\\" \\\\\\n\\t--output \\\"$HIA_LIBRARY_OUTPUT\\\" \\\\\\n\\t--components \\\"$HIA_LIBRARY_COMPONENTS\\\"\\n{\\\"compiler_attempts\\\": 20, \\\"compiler_calls\\\": 20, \\\"guest_entries\\\": 0, \\\"native_entries\\\": 0, \\\"objects\\\": [{\\\"bytes\\\": 10064, \\\"git_blob\\\": \\\"b134611afbdef31a04b9aa28b1d51a4a6585399e\\\", \\\"path\\\": \\\"/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01/objects/bitmap-and.o\\\", \\\"sha256\\\": \\\"1c75081f70a880987add9a0d5f0ef4cc2be66ce8c186c3a006a8c3ff5272265b\\\"}, {\\\"bytes\\\": 3320, \\\"git_blob\\\": \\\"c2c883c5040efd8268c636299fd7dbd2de7a9f22\\\", \\\"path\\\": \\\"/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01/objects/crc16.o\\\", \\\"sha256\\\": \\\"3a51d3dcf18c74b654b8ec8948793dcce7851749c4c3327696bb2a24f462aae8\\\"}, {\\\"bytes\\\": 6560, \\\"git_blob\\\": \\\"10c698d1537477db66e40cae7cbe7c9128d14536\\\", \\\"path\\\": \\\"/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01/objects/crc32.o\\\", \\\"sha256\\\": \\\"819eb3c0d663a8ef9814a70fa8821d9097d5e27dc09f576f59a9c58237455c6a\\\"}, {\\\"bytes\\\": 5248, \\\"git_blob\\\": \\\"e5c62bf20820596f019067dbf1d59099d666643a\\\", \\\"path\\\": \\\"/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01/objects/lcm.o\\\", \\\"sha256\\\": \\\"b3b744f93e01c5f325a9fc1ca771816fb144ecd6bff1c6f9de98c127682df57b\\\"}, {\\\"bytes\\\": 9248, \\\"git_blob\\\": \\\"4444eff9dc81bc2269cfb68ad4d94cb774d404b8\\\", \\\"path\\\": \\\"/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01/objects/rational.o\\\", \\\"sha256\\\": \\\"c60f70801fd202a9d4acb99c5918923b9cf20bc8f119694cdfd489a57cc591b2\\\"}, {\\\"bytes\\\": 4456, \\\"git_blob\\\": \\\"fc42def1b39910329950cc059416bdd0f36a6733\\\", \\\"path\\\": \\\"/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01/objects/bitrev.o\\\", \\\"sha256\\\": \\\"91a96084eb7ba4c85d85566344b44632f5567190421cc0725ec803603d26ba7f\\\"}, {\\\"bytes\\\": 3888, \\\"git_blob\\\": \\\"fd5e1fa79f2769ce3069cf617f6d458eb4d7086b\\\", \\\"path\\\": \\\"/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01/objects/gcd.o\\\", \\\"sha256\\\": \\\"c4040edc4ce18de3ab2380dadddbd1815cb9f5c15d670e42634c0b65b0a975d2\\\"}, {\\\"bytes\\\": 2848, \\\"git_blob\\\": \\\"8ec8aff57f384a1ec1a1a0d59538f5195eb228e7\\\", \\\"path\\\": \\\"/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01/objects/int-sqrt.o\\\", \\\"sha256\\\": \\\"bf1ce4540cbf0161ec9962820f0ffb3e59a5a88b0f01f1b275596b344112ca0a\\\"}, {\\\"bytes\\\": 4720, \\\"git_blob\\\": \\\"7ff667c6dd3c6055aad27f1f672eb0c7ee9b3f02\\\", \\\"path\\\": \\\"/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01/objects/sw-hweight.o\\\", \\\"sha256\\\": \\\"5ffa9898dcb710514f5c9a6c0214411a46650ae722bf914e13b852e299bc0fe5\\\"}, {\\\"bytes\\\": 2696, \\\"git_blob\\\": \\\"5eac2363de12ea75dd65c4893cae4f6029013f83\\\", \\\"path\\\": \\\"/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01/objects/ether-crc.o\\\", \\\"sha256\\\": \\\"61fa8904a952b2541eb609ef9aac619eed5b16c9b4a32e38f75c02ca5abe886e\\\"}], \\\"report\\\": \\\"/tmp/heptakernel-hia-primary-all-ten-8180-01/ordinary-output-01/report.json\\\", \\\"status\\\": \\\"PASS\\\"}\\n\"\n  },\n  \"saved_report\": {\n    \"bytes\": 53766,\n    \"sha256\": \"af4922863ecbb7bd6460e380310f239c173f6ffc592e019a81fb0214d9d62c0b\",\n    \"git_blob\": \"b44f62a8a564ecf8a2b66fee20e2074b6ede0766\"\n  },\n  \"actual_compiler_calls\": 20,\n  \"actual_GCC_calls\": 0,\n  \"actual_native_calls\": 0,\n  \"actual_guest_calls\": 0,\n  \"original_terminal_matches_all_ten_report_objects\": true,\n  \"rerun\": false\n}\n".encode()
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def check(b,e):
 got=ident(b);assert all(got[k]==e[k] for k in got if k in e),(got,e)
 return b
def read(p,e=None):
 p=Path(p);s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink()
 b=p.read_bytes()
 if e:
  check(b,e)
  if "mode" in e:assert stat.S_IMODE(s.st_mode)==e["mode"]
 return b
req=json.loads(read(ROOT/"request.json"));pre=json.loads(read(ROOT/"preflight.json",{"git_blob":"73cbc449a70ee9a4a1176d4eba84fcaf0463b344"}))
rep=json.loads(read(ROOT/"ordinary-output-01/report.json",REPORT_ID));manifest=json.loads(read(ROOT/"repo/compatibility/hia-library-components.json"))
def postcheck():
 for e in pre["inputs"]:read(e["path"],e)
 for e in pre["tools_after"]:
  assert str(Path(e["requested_path"]).resolve(strict=True))==e["path"]
  read(e["path"],e)
postcheck()
assert rep["status"]=="PASS" and len(rep["commands"])==20 and rep["compiler_calls"]==rep["compiler_processes_completed"]==20
assert rep["requested_components"]==req["expected_component_ids"]==rep["resolved_components"]
assert rep["all_original_inputs_unchanged"] and rep["all_retained_outputs_unchanged"]
assert rep["GCC_calls"]==rep["native_entries"]==rep["guest_entries"]==0
EH=struct.Struct("<16sHHIQQQIHHHHHH");SH=struct.Struct("<IIQQQQIIQQ");SY=struct.Struct("<IBBHQQ");RE=struct.Struct("<QQq")
def cstr(b,p):return b[p:b.index(b"\0",p)].decode("ascii")
def elf(b):
 h=EH.unpack_from(b);assert h[0][:7]==b"\x7fELF\x02\x01\x01" and h[1:3]==(1,62) and h[11]==64 and h[6]+h[12]*64<=len(b)
 rows=[SH.unpack_from(b,h[6]+i*64) for i in range(h[12])];z=rows[h[13]];names=b[z[4]:z[4]+z[5]];result={}
 for x in rows:
  if not x[0]:continue
  n=cstr(names,x[0]);assert n not in result and x[4]+x[5]<=len(b);result[n]=(x,b[x[4]:x[4]+x[5]])
 return rows,result
checked=[]
for item,obs in zip(manifest["components"],rep["components"]):
 assert item["id"]==obs["id"] and obs["status"]=="PASS"
 raw=read(obs["object"]["path"],dict(obs["object"],mode=0o600));check(raw,item["expected_object"])
 source=read(ROOT/"repo"/item["source"]["path"],obs["source"]);check(source,item["source"])
 assert source==read(ROOT/"ordinary-output-01"/item["id"]/"source.hepta.in",dict(item["source"],mode=0o400))
 commands=[x for x in rep["commands"] if x["component"]==item["id"]];assert len(commands)==2
 for cmd in commands:
  assert cmd["launched"] and cmd["exit_code"]==0 and cmd["stderr"]["bytes"]==0
  assert read(cmd["stdout_path"],dict(cmd["stdout"],mode=0o600))==raw
  assert read(cmd["stderr_path"],dict(cmd["stderr"],mode=0o600))==b""
  check(source,cmd["stdin"])
 sections,s=elf(raw);text=s[".text"][1];meta=s[".hia.abi"][1]
 check(text,item["expected_text"]);check(meta,item["expected_metadata"]);assert meta[:8]==b"HIALVW01"
 syrow,syraw=s[".symtab"];assert syrow[9]==24 and len(syraw)%24==0
 sr=sections[syrow[6]];strings=raw[sr[4]:sr[4]+sr[5]];symbols=[SY.unpack_from(syraw,i) for i in range(0,len(syraw),24)]
 rel=[]
 if ".rela.text" in s:
  rr,rb=s[".rela.text"];assert rr[9]==24 and len(rb)%24==0
  for pos in range(0,len(rb),24):
   off,info,addend=RE.unpack_from(rb,pos);idx=info>>32;assert idx<len(symbols) and off+4<=len(text)
   rel.append({"offset":off,"import":cstr(strings,symbols[idx][0]),"type":info&0xffffffff,"addend":addend})
 assert rel==item.get("expected_relocations",[])
 checked.append({"id":item["id"],"object":ident(raw),"whole_text":ident(text),"whole_metadata":ident(meta),"relocations":rel,"both_stdout_copies_equal":True})
assert len(checked)==10
assert not SEAL.exists() and not SEAL.is_symlink();SEAL.mkdir(mode=0o700)
rp=ROOT/"original-execution.json";assert not rp.exists()
with rp.open("xb") as f:f.write(RECEIPT)
rp.chmod(0o600);assert read(rp)==RECEIPT
members=[];data={}
for p in [ROOT]+sorted(ROOT.rglob("*")):
 assert not p.is_symlink();name="." if p==ROOT else str(p.relative_to(ROOT));mode=stat.S_IMODE(p.stat().st_mode)
 if p.is_dir():members.append({"path":name,"kind":"directory","mode":mode})
 else:
  b=read(p);data[name]=b;members.append({"path":name,"kind":"file","mode":mode,**ident(b)})
assert len(data)==79,len(data)
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode="w",format=tarfile.PAX_FORMAT) as tf:
 for e in members:
  t=tarfile.TarInfo(e["path"]);t.mode=e["mode"];t.mtime=0
  if e["kind"]=="directory":t.type=tarfile.DIRTYPE;tf.addfile(t)
  else:t.size=e["bytes"];tf.addfile(t,io.BytesIO(data[e["path"]]))
tar=buf.getvalue();archive=gzip.compress(tar,compresslevel=6,mtime=0);encoded=base64.b64encode(archive)+b"\n"
assert gzip.decompress(base64.b64decode(encoded[:-1],validate=True))==tar
with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as tf:
 rows=tf.getmembers();assert len(rows)==len(members)
 for t,e in zip(rows,members):
  assert t.name==e["path"] and t.mode==e["mode"]
  if e["kind"]=="file":assert tf.extractfile(t).read()==data[e["path"]]
  else:assert t.isdir()
postcheck()
for e in members:
 p=ROOT if e["path"]=="." else ROOT/e["path"];assert stat.S_IMODE(p.stat().st_mode)==e["mode"]
 if e["kind"]=="file":assert read(p,e)==data[e["path"]]
result={"schema":"heptakernel.primary-all-ten-complete-saved-review.v1","status":"ALL_TEN_ORIGINAL_OBJECTS_STREAMS_METADATA_RELOCATIONS_AND_INPUTS_PASS","original_report":REPORT_ID,"original_execution":ident(RECEIPT),"original_terminal":"15c104","compiler_calls":20,"new_subject_calls_in_review":0,"GCC_calls":0,"native_calls":0,"guest_calls":0,"original_input_files_rechecked":14,"tools_rechecked":5,"checked_components":checked,"complete_archive_files":len(data),"complete_archive_members":len(members),"all_archive_member_bytes_and_modes_equal":True,"all_original_inputs_unchanged":True,"actual_expected_totals":req["expected"],"archive":ident(archive),"tar":ident(tar),"base64":ident(encoded),"scope":"First combined all-ten ordinary object build. No new runtime or full-kernel qualification."}
am={"schema":"heptakernel.primary-all-ten-original-scene.v1","root":str(ROOT),"seal_root":str(SEAL),"original_terminal":"15c104","files":len(data),"member_count":len(members),"members":members,"archive":ident(archive),"tar":ident(tar),"base64":ident(encoded),"new_subject_calls":0}
def save(name,b):
 p=SEAL/name
 with p.open("xb") as f:f.write(b)
 p.chmod(0o600);assert read(p)==b
 return dict(path=str(p),**ident(b))
saved=[save("original-scene.tar.gz",archive),save("original-scene.tar.gz.b64",encoded),save("archive-manifest.json",(json.dumps(am,indent=2,sort_keys=True)+"\n").encode()),save("saved-result-review.json",(json.dumps(result,indent=2,sort_keys=True)+"\n").encode())]
print(json.dumps({"status":result["status"],"files":len(data),"members":len(members),"new_subject_calls":0,"saved":saved},sort_keys=True))
