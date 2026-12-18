from pathlib import Path
import base64,gzip,hashlib,io,json,stat,sys,tarfile
ROOT=Path("/tmp/heptakernel-mul-add-div-generic-8180-01")
SEAL=Path("/tmp/heptakernel-mul-add-div-generic-compile-seal-8180-01")
QUAL=Path("/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored")
DESCRIPTOR={"bytes":20536,"sha256":"18004430b6e8c10afd42c1d5961ac9eeed4f181b013ce100adb7d1ddcbb4fb1a","git_blob":"9b96833e1aa5fc90916da8faaa955cfee25b1dc7"}
MAX_FILE=64*1024*1024
MAX_ALL=128*1024*1024
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def read(path):
 st=path.lstat()
 assert stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_nlink==1 and st.st_size<=MAX_FILE
 raw=path.read_bytes();after=path.lstat()
 assert len(raw)==st.st_size and (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
 return raw,{"path":str(path),"mode":stat.S_IMODE(st.st_mode),**identity(raw)}
def fixed(row):
 return {k:row[k] for k in ("bytes","sha256","git_blob")}
def inventory(root):
 assert root.resolve(strict=True)==root and root.is_dir() and not root.is_symlink()
 rows={}
 for path in sorted(root.rglob("*")):
  st=path.lstat();assert not path.is_symlink()
  if stat.S_ISDIR(st.st_mode):continue
  rows[str(path)]=read(path)[1]
 return rows
def serial(value):
 return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
def main():
 assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize
 descriptor=read(SEAL/"seal-inputs.json")[0];assert identity(descriptor)==DESCRIPTOR
 req=json.loads(descriptor)
 assert req["original_root"]==str(ROOT) and req["seal_root"]==str(SEAL) and req["qualification_root"]==str(QUAL)
 assert set(inventory(SEAL))=={str(SEAL/name) for name in ("seal_originals.py","seal-inputs.json","original-execution.json")}
 assert len(req["members"])==req["member_count"]==48 and len({r["path"] for r in req["members"]})==48
 assert req["budget_maximum"]==MAX_ALL and req["maximum_member_bytes"]==MAX_FILE and req["maximum_members"]==96
 before=inventory(ROOT);assert len(before)==45 and sum(r["bytes"] for r in before.values())==5828628
 expected_old={r["source"]:r for r in req["members"] if r["path"].startswith("task/")}
 assert set(before)==set(expected_old)
 for path,row in before.items():assert fixed(row)==fixed(expected_old[path]) and row["mode"]==expected_old[path]["mode"]
 qual_raw=read(Path(req["qualification_reference"]["path"]))[0]
 assert identity(qual_raw)==fixed(req["qualification_reference"])
 qual_ref=json.loads(qual_raw);qualification=inventory(QUAL)
 wanted={str(QUAL/r["path"]):r for r in qual_ref["files"]}
 assert len(wanted)==49 and set(qualification)==set(wanted)
 assert sum(r["bytes"] for r in qualification.values())==qual_ref["bytes"]==9995714
 for path,row in qualification.items():assert fixed(row)==fixed(wanted[path]) and row["mode"]==wanted[path]["mode"]
 python=Path(req["python"]["requested"]).resolve(strict=True)
 assert str(python)==req["python"]["path"] and Path(sys.executable).resolve(strict=True)==python
 python_row=read(python)[1];assert fixed(python_row)==fixed(req["python"]) and python_row["mode"]==req["python"]["mode"]
 external={r["path"]:r for r in req["external_original_files"]}
 def charge(pending=0,logical_tar=0):
  assert type(pending) is int and pending>=0 and type(logical_tar) is int and logical_tar>=0
  rows={}
  for root in (ROOT,SEAL,QUAL):
   for path,row in inventory(root).items():
    if path in rows:assert rows[path]==row
    rows[path]=row
  rows[str(python)]=read(python)[1]
  for path,wanted in external.items():
   row=read(Path(path))[1];assert fixed(row)==fixed(wanted) and row["mode"]==wanted["mode"];rows[path]=row
  physical=sum(r["bytes"] for r in rows.values())
  assert physical+pending+logical_tar<=MAX_ALL
  return {"inventory":rows,"physical_files":len(rows),"physical_bytes":physical,"pending_output_bytes":pending,"logical_tar_bytes":logical_tar,"total_charged":physical+pending+logical_tar,"maximum":MAX_ALL}
 def save(name,data,logical_tar=0):
  assert len(data)<=MAX_FILE
  charge(len(data)+req["receipt_reserve_bytes"],logical_tar)
  path=SEAL/name
  with path.open("xb") as f:assert f.write(data)==len(data)
  path.chmod(0o600);assert read(path)[0]==data
  charge(req["receipt_reserve_bytes"],logical_tar)
  return read(path)[1]
 initial=charge()
 member_data=[]
 for row in req["members"]:
  path=Path(row["path"]);assert not path.is_absolute() and str(path)==row["path"] and ".." not in path.parts and "\\" not in row["path"]
  data,actual=read(Path(row["source"]))
  assert fixed(actual)==fixed(row) and actual["mode"]==row["mode"]
  member_data.append((row,data))
 logical_bound=((sum(512+((len(data)+511)//512)*512 for row,data in member_data)+1024+10239)//10240)*10240
 gzip_bound=logical_bound+65536
 b64_bound=4*((gzip_bound+2)//3)+1
 charge(gzip_bound+b64_bound+req["receipt_reserve_bytes"],logical_bound)
 buffer=io.BytesIO()
 with tarfile.open(fileobj=buffer,mode="w",format=tarfile.USTAR_FORMAT) as tar:
  for row,data in member_data:
   info=tarfile.TarInfo(row["path"]);info.size=len(data);info.mode=row["mode"];info.uid=0;info.gid=0;info.mtime=0;info.uname="";info.gname=""
   tar.addfile(info,io.BytesIO(data))
 tar_raw=buffer.getvalue();assert len(tar_raw)<=logical_bound
 archive=gzip.compress(tar_raw,compresslevel=9,mtime=0);assert len(archive)<=gzip_bound
 assert gzip.decompress(archive)==tar_raw
 with tarfile.open(fileobj=io.BytesIO(tar_raw),mode="r:") as tar:
  members=tar.getmembers()
  assert len(members)==48 and [m.name for m in members]==[row["path"] for row,data in member_data]
  for m,(row,data) in zip(members,member_data):
   assert m.isreg() and not m.pax_headers and m.mode==row["mode"] and m.uid==m.gid==m.mtime==0 and m.uname==m.gname==""
   stream=tar.extractfile(m);assert stream is not None
   readback=stream.read();assert readback==data and identity(readback)==fixed(row)
 encoded=base64.b64encode(archive)+b"\n"
 assert len(encoded)<=b64_bound and base64.b64decode(encoded[:-1],validate=True)==archive and base64.b64encode(archive)+b"\n"==encoded
 archive_row=save("original-scene.tar.gz",archive,len(tar_raw))
 transport_row=save("original-scene.tar.gz.b64",encoded,len(tar_raw))
 assert read(SEAL/"original-scene.tar.gz")[0]==archive and base64.b64decode(read(SEAL/"original-scene.tar.gz.b64")[0][:-1],validate=True)==archive
 assert inventory(ROOT)==before and inventory(QUAL)==qualification
 for row,data in member_data:assert read(Path(row["source"]))[0]==data
 manifest={"schema":"heptakernel.generic-mul-add-div-original-scene-archive.v1","status":"COMPLETE_ORIGINAL_SCENE_BYTES_PRESERVED",
  "descriptor":DESCRIPTOR,"original_root":str(ROOT),"seal_root":str(SEAL),"archive":archive_row,"canonical_base64":transport_row,"expanded_tar":identity(tar_raw),
  "format":"files-only USTAR and zero-time gzip; no filesystem extraction or executable archive member invoked",
  "member_count":48,"payload_bytes":sum(len(data) for row,data in member_data),"members":req["members"],"original_compile_files":45,
  "original_compile_inventory":[{"path":str(Path(p).relative_to(ROOT)),**{k:v for k,v in row.items() if k!="path"}} for p,row in before.items()],
  "qualification_root":str(QUAL),"qualification_reference":req["qualification_reference"],"qualification_count":49,
  "qualification_files":[{"path":str(Path(p).relative_to(QUAL)),**{k:v for k,v in row.items() if k!="path"}} for p,row in qualification.items()],
  "complete_original_and_qualification_reread":True,"gzip_crc_and_whole_tar_verified":True,"all_member_modes_and_three_identities_verified":True,
  "canonical_base64_whole_inverse":True,"new_subject_calls":0,"historical_restore_scope":req["source_scene_status"]}
 manifest_row=save("archive-manifest.json",serial(manifest),len(tar_raw))
 final=charge(req["receipt_reserve_bytes"],len(tar_raw))
 receipt={"schema":"heptakernel.generic-mul-add-div-original-scene-custody.v1","status":"COMPLETE_48_MEMBER_ORIGINAL_CUSTODY_PASS",
  "source":read(Path(__file__).resolve(strict=True))[1],"descriptor":read(SEAL/"seal-inputs.json")[1],"manifest":manifest_row,
  "original_compile_checkpoint":req["original_compile_checkpoint"],"archive":archive_row,"transport":transport_row,"logical_tar":identity(tar_raw),
  "initial_budget":initial,"budget_before_this_receipt":final,"new_HIA_compiler_calls":0,"new_GCC_calls":0,"new_native_entries":0,"new_guest_entries":0,
  "original_inputs_unchanged":True,"shared49_bytes_and_modes_unchanged":True,"budget_scope":"All dedicated roots, standalone original receipts and Python are charged by physical path; expanded TAR is also charged explicitly. No real-time filesystem quota is claimed."}
 receipt_raw=serial(receipt);assert len(receipt_raw)<req["receipt_reserve_bytes"]
 receipt_row=save("custody.json",receipt_raw,len(tar_raw))
 complete=charge(0,len(tar_raw))
 assert inventory(ROOT)==before and inventory(QUAL)==qualification
 print(json.dumps({"status":receipt["status"],"archive":archive_row,"transport":transport_row,"manifest":manifest_row,"custody":receipt_row,"members":48,"original_compile_files":45,
  "physical_files":complete["physical_files"],"physical_bytes":complete["physical_bytes"],"expanded_tar_bytes":len(tar_raw),"total_charged":complete["total_charged"],"maximum":MAX_ALL,"new_subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
