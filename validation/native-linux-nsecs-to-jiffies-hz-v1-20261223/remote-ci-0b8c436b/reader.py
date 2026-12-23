import hashlib,json,os,pathlib,stat,sys,zipfile
B=pathlib.Path("/home/qian-qi/.heptakernel-active-6caa/linux-nsecs-to-jiffies-hz-ci-0b8c-artifact-r1")
E=B/"member-readback-r1"
Z=B/"original-artifact.zip"
I=B/"original-archive-index.json"
def identity(p):
 s=p.lstat()
 assert stat.S_ISREG(s.st_mode) and not p.is_symlink(),str(p)
 data=p.read_bytes()
 return {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest(),"mode":stat.S_IMODE(s.st_mode),"stat":[s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]}
before={p.name:identity(p) for p in (Z,I)}
assert before[Z.name]["bytes"]==12936234
assert before[Z.name]["sha256"]=="8c03657133e6eb446a72c9f3565113547de0fc817f9a0a2c0cbaf11699deb6f1"
assert before[Z.name]["git_blob"]=="cbb0d8e2d6b3691e1ccc1542e176e461312af085"
index=json.loads(I.read_bytes())
assert (index["head"],index["run_id"],index["job_id"],index["artifact_id"])==("0b8c436bd1ba16cdee4b0f5f298287e4c9a5c099",51411525722,158856650238,17695403336)
assert index["member_count"]==368 and index["payload_bytes"]==346816495
assert index["largest_member_bytes"]==71896632
assert before[I.name]["bytes"]==134576 and before[I.name]["sha256"]=="bf47e08861258d111784ee44d4e43ee1bd9262e192ddcdb14d5695d7fd004bf5"
assert before[I.name]["git_blob"]=="25f4345afc139cf40f7c7a5ef788789036545a54"
BOUNDS={"members":512,"member_bytes":72*1048576,"payload_bytes":384*1048576,"stream_chunk_bytes":1048576}
assert index["member_count"]<=BOUNDS["members"] and index["payload_bytes"]<=BOUNDS["payload_bytes"]
keep={"nsecs_to_jiffies_hz-build/report.json","nsecs_to_jiffies_hz-host/report.json","nsecs_to_jiffies_hz-replay/report.json","nsecs_to_jiffies_hz-build/admission/static-link-report.json","nsecs-to-jiffies-hz-source/report.json","static-admission-source/report.json","restored-tools/report.json"}
def barrier(event,args):
 if event in ("subprocess.Popen","os.system","ctypes.dlopen","ctypes.dlsym") or event.startswith(("os.exec","os.spawn")):
  raise RuntimeError("forbidden execution")
sys.addaudithook(barrier)
api_raw=sys.stdin.buffer.read(1048577)
assert len(api_raw)<=1048576
api_files=json.loads(api_raw)
assert set(api_files)=={"original-jobs-mcp.json","original-artifacts-mcp.json","original-commit-runs-mcp.json"}
for value in api_files.values():
 assert isinstance(value,str)
 assert all(term not in value.lower() for term in ("oaiusercontent.com","x-amz-signature","&sig=","?sig="))
E.mkdir(mode=0o700,exist_ok=False)
A=E/"original-api"
A.mkdir(mode=0o700)
api_identities={}
for name,value in api_files.items():
 dest=A/name
 with dest.open("xb") as out:out.write(value.encode())
 os.chmod(dest,0o644)
 api_identities[name]=identity(dest)
members={}
line_counts={}
with zipfile.ZipFile(Z) as archive:
 infos=archive.infolist()
 assert len(infos)==368 and len({x.filename for x in infos})==368
 assert keep<=set(x.filename for x in infos)
 assert sum(x.file_size for x in infos)==346816495 and sum(x.file_size for x in infos)<=BOUNDS["payload_bytes"]
 for entry in infos:
  name=entry.filename
  path=pathlib.PurePosixPath(name)
  assert not entry.is_dir() and not path.is_absolute() and ".." not in path.parts and "\\" not in name
  assert str(path)==name and entry.file_size<=BOUNDS["member_bytes"] and not(entry.flag_bits&1)
  assert name==entry.orig_filename and "\0" not in name
  mode=(entry.external_attr>>16)&65535
  assert stat.S_ISREG(mode), (name,mode)
  expected=index["files"][name]
  assert expected=={"bytes":entry.file_size,"compressed_bytes":entry.compress_size,"compression":entry.compress_type,"crc32":entry.CRC,"external_attributes":entry.external_attr,"is_directory":entry.is_dir(),"unix_mode":mode,"flag_bits":entry.flag_bits,"header_offset":entry.header_offset}
  sha=hashlib.sha256();git=hashlib.sha1(b"blob "+str(entry.file_size).encode()+b"\0")
  total=0;selected=[];newlines=0;tail=b""
  with archive.open(entry,"r") as inp:
   while True:
    block=inp.read(1048576)
    if not block:break
    total+=len(block);assert total<=entry.file_size
    sha.update(block);git.update(block)
    if name.endswith(".jsonl"):newlines+=block.count(b"\n");tail=block[-1:]
    if name in keep:selected.append(block)
  assert total==entry.file_size
  members[name]={**expected,"sha256":sha.hexdigest(),"git_blob":git.hexdigest()}
  if name.endswith(".jsonl"):line_counts[name]={"lines":newlines,"last_byte_hex":tail.hex()}
  if name in keep:
   dest=E/"retained-originals"/name
   dest.parent.mkdir(parents=True,exist_ok=True)
   with dest.open("xb") as out:out.write(b"".join(selected))
   os.chmod(dest,stat.S_IMODE(mode))
   assert identity(dest)["git_blob"]==git.hexdigest() and identity(dest)["mode"]==stat.S_IMODE(mode)
after={p.name:identity(p) for p in (Z,I)}
assert before==after
report={"schema":"heptakernel.nsecs-original-ci-member-readback.v1","result":"PASS","head":index["head"],"run_id":index["run_id"],"job_id":index["job_id"],"artifact_id":index["artifact_id"],"original_before":before,"original_after":after,"members":members,"member_count":368,"payload_bytes":346816495,"largest_member_bytes":max(x["bytes"] for x in members.values()),"retained_original_paths":sorted(keep),"archive_only_bounds":BOUNDS,"original_api_receipts":api_identities,"jsonl_line_counts":line_counts,"api_envelope_note":"The first download saved the tools 17-byte text acknowledgements. The complete structured MCP responses are preserved separately here without changing those originals.","archive_mode_semantics":"ZIP member mode attributes are preserved as received; they are not an independent original filesystem mode attestation.","scope":"Standard-library data reads only. Each original ZIP member fully decompressed and CRC/SHA256/Git identity checked. No project imports, tests, model, compiler, decoder, loader or native calls. Private transfer URL, request and job excluded."}
raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
(E/"report.json").write_bytes(raw)
print(json.dumps({"result":"PASS","member_count":368,"payload_bytes":346816495,"largest_member_bytes":report["largest_member_bytes"],"original_inputs_unchanged":True,"selected_original_reports":7,"report_bytes":len(raw),"report_sha256":hashlib.sha256(raw).hexdigest(),"report_git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),"new_native_calls":0},sort_keys=True))
