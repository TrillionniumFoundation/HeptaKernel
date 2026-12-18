from pathlib import Path
import base64,gzip,hashlib,io,json,stat,sys,tarfile
ROOT=Path("/tmp/heptakernel-mul-add-div-generic-native-8180-01")
SEAL=Path("/tmp/heptakernel-mul-add-div-generic-native-seal-8180-01")
DESCRIPTOR={"bytes":64543,"sha256":"8132590b7ae8751ce382a8aeb97e7e9adcd1fe892ab0ded671d6ab5be697cd86","git_blob":"a099a2c8cf3d45b3ebdd3c908c9fa53a553c98ea"}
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
 descriptor=read(SEAL/"seal-inputs.json")[0]
 assert identity(descriptor)==DESCRIPTOR
 req=json.loads(descriptor)
 assert req["native_root"]==str(ROOT) and req["seal_root"]==str(SEAL)
 assert req["maximum_member_bytes"]==MAX_FILE and req["maximum_all_bytes"]==MAX_ALL and req["maximum_members"]==96
 assert req["member_count"]==len(req["members"])==15
 assert len({r["path"] for r in req["members"]})==15
 expected=req["inventory"]
 assert len(expected)==123 and all(p==r["path"] for p,r in expected.items())
 roots={k:Path(v) for k,v in req["charged_roots"].items()}
 assert roots["task"]==ROOT and len(roots)==4
 for p in list(roots.values())+[SEAL]:
  assert p.resolve(strict=True)==p and p.is_dir() and not p.is_symlink()
 for p in list(roots.values())+[SEAL]:
  for q in list(roots.values())+[SEAL]:
   if p!=q:assert p not in q.parents
 initial_names={r["path"] for r in req["initial_seal_files"]}|{str(SEAL/"seal_originals.py"),str(SEAL/"seal-inputs.json")}
 assert set(inventory(SEAL))==initial_names and len(initial_names)==6
 for row in req["initial_seal_files"]:
  actual=read(Path(row["path"]))[1]
  assert actual==row
 assert Path(sys.executable).resolve(strict=True)==Path("/usr/bin/python3.13")
 def retained():
  rows={}
  for root in roots.values():
   rows.update(inventory(root))
  for wanted in req["external_files"]:
   path=Path(wanted["path"])
   assert path.resolve(strict=True)==path
   rows[str(path)]=read(path)[1]
  assert rows==expected
  return rows
 before=retained()
 native_before=inventory(ROOT)
 assert len(native_before)==14 and sum(r["bytes"] for r in native_before.values())==req["original_native_root_bytes"]==4848256
 assert {r["source"] for r in req["members"] if r["path"].startswith("task/")}==set(native_before)
 report=json.loads(read(ROOT/"native-01/report.json")[0])
 assert identity(read(ROOT/"native-01/report.json")[0])==req["native_report"]
 assert report["status"]=="NATIVE_ARITHMETIC_SEMANTICS_PASS" and len(report["commands"])==2
 assert [r["label"] for r in report["commands"]]==["gcc-build","native"]
 assert all(r["exit_code"]==0 and r["stderr"]["bytes"]==0 and r["cleanup"]["closed"] and not r["cleanup"]["signals"] and not r["cleanup"]["reaped"] for r in report["commands"])
 assert report["commands"][0]["stdout"]["bytes"]==0
 assert report["final_cleanup"]["closed"] and not report["final_cleanup"]["signals"] and not report["final_cleanup"]["reaped"]
 stdout=read(ROOT/"native-01/native.stdout")[0]
 frozen=read(Path(req["expected_stdout"]["path"]))[0]
 assert stdout==frozen and identity(stdout)==fixed(req["expected_stdout"]) and stdout.endswith(b"\n")
 summary=json.loads(stdout.rsplit(b"\n",2)[-2])
 assert summary==report["result"] and summary["cases"]==summary["hia_calls"]==summary["linux_reference_calls"]==summary["wide_oracle_calls"]==47950
 assert summary["fingerprint"]=="22376f5678c982aa" and summary["groups"]==[4096,9000,30543,159,4096,56]
 assert report["new_hia_compilations"]==report["new_guest_entries"]==0
 native=read(ROOT/"native-01/generic-mul-add-div-native")[0]
 assert identity(native)==report["native"]
 assert base64.b64decode(read(SEAL/"generic-mul-add-div-native.b64")[0][:-1],validate=True)==native
 linked=json.loads(read(SEAL/"linked-byte-review.json")[0])
 assert identity(read(SEAL/"linked-byte-review.json")[0])==req["original_linked_result"]
 assert linked["native"]==report["native"] and linked["object"]==req["original_object"]==report["object"]
 assert linked["whole_HIA_text"]==report["canonical_object"]["text"] and linked["complete_metadata"]==report["canonical_object"]["metadata"]
 assert linked["whole_HIA_text"]["bytes"]==3137 and linked["complete_metadata"]["bytes"]==352
 execution=json.loads(read(SEAL/"original-execution.json")[0])
 assert identity(read(SEAL/"original-execution.json")[0])==req["original_native_execution"]
 assert execution["method"]==identity(read(ROOT/"native_once.py")[0])
 assert execution["original_execution"]["exit_code"]==0 and json.loads(execution["original_execution"]["output"])==report
 assert execution["actual_subjects"]=={"GCC":1,"native":1,"HIA_compiler":0,"guest":0}
 def charge(pending=0,logical_tar=0):
  assert type(pending) is int and pending>=0 and type(logical_tar) is int and logical_tar>=0
  rows=retained()
  rows.update(inventory(SEAL))
  physical=sum(r["bytes"] for r in rows.values())
  assert physical+pending+logical_tar<=MAX_ALL
  return {"inventory":rows,"physical_files":len(rows),"physical_bytes":physical,"pending_output_bytes":pending,"logical_tar_bytes":logical_tar,"total_charged":physical+pending+logical_tar,"maximum":MAX_ALL}
 def save(name,data,logical_tar=0):
  assert len(data)<=MAX_FILE
  charge(len(data)+req["receipt_reserve_bytes"],logical_tar)
  path=SEAL/name
  with path.open("xb") as f:assert f.write(data)==len(data)
  path.chmod(0o600)
  assert read(path)[0]==data
  charge(req["receipt_reserve_bytes"],logical_tar)
  return read(path)[1]
 initial=charge()
 member_data=[]
 for row in req["members"]:
  path=Path(row["path"])
  assert not path.is_absolute() and str(path)==row["path"] and ".." not in path.parts and "\\" not in row["path"]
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
 tar_raw=buffer.getvalue()
 assert len(tar_raw)<=logical_bound
 archive=gzip.compress(tar_raw,compresslevel=9,mtime=0)
 assert len(archive)<=gzip_bound and gzip.decompress(archive)==tar_raw
 with tarfile.open(fileobj=io.BytesIO(tar_raw),mode="r:") as tar:
  members=tar.getmembers()
  assert len(members)==15 and [m.name for m in members]==[r["path"] for r,data in member_data]
  for m,(row,data) in zip(members,member_data):
   assert m.isreg() and not m.pax_headers and m.mode==row["mode"] and m.uid==m.gid==m.mtime==0 and m.uname==m.gname==""
   stream=tar.extractfile(m);assert stream is not None
   actual=stream.read()
   assert actual==data and identity(actual)==fixed(row)
 encoded=base64.b64encode(archive)+b"\n"
 assert len(encoded)<=b64_bound and base64.b64decode(encoded[:-1],validate=True)==archive
 assert base64.b64encode(archive)+b"\n"==encoded
 archive_row=save("original-native-scene.tar.gz",archive,len(tar_raw))
 transport_row=save("original-native-scene.tar.gz.b64",encoded,len(tar_raw))
 assert read(SEAL/"original-native-scene.tar.gz")[0]==archive
 assert base64.b64decode(read(SEAL/"original-native-scene.tar.gz.b64")[0][:-1],validate=True)==archive
 assert retained()==before and inventory(ROOT)==native_before
 for row,data in member_data:assert read(Path(row["source"]))[0]==data
 manifest={"schema":"heptakernel.generic-mul-add-div-native-scene-archive.v1","status":"COMPLETE_ORIGINAL_NATIVE_BYTES_PRESERVED",
  "descriptor":DESCRIPTOR,"native_root":str(ROOT),"seal_root":str(SEAL),"archive":archive_row,"canonical_base64":transport_row,"expanded_tar":identity(tar_raw),
  "format":"files-only USTAR and zero-time gzip; no executable archive member invoked",
  "member_count":15,"native_original_files":14,"root_original_execution_receipts":1,
  "payload_bytes":sum(len(data) for row,data in member_data),"members":req["members"],
  "native_report":req["native_report"],"original_execution":req["original_native_execution"],"linked_result":req["original_linked_result"],
  "prior_complete_compile_custody":req["compile_custody_ready"],"prior_compile_archive":req["compile_archive"],"prior_compile_archive_manifest":req["compile_archive_manifest"],
  "prior_compile_inputs_not_duplicated":True,"shared49_not_duplicated":True,
  "full_stdout_equality":identity(stdout),"whole_summary":summary,
  "all123_retained_files_unchanged":True,"all6_host_tools_unchanged":True,
  "gzip_crc_and_whole_tar_verified":True,"all_member_modes_and_three_identities_verified":True,"canonical_base64_whole_inverse":True,
  "new_HIA_compiler_calls":0,"new_GCC_calls":0,"new_native_entries":0,"new_guest_entries":0}
 manifest_row=save("archive-manifest.json",serial(manifest),len(tar_raw))
 before_receipt=charge(req["receipt_reserve_bytes"],len(tar_raw))
 receipt={"schema":"heptakernel.generic-mul-add-div-native-scene-custody.v1","status":"COMPLETE_15_MEMBER_NATIVE_CUSTODY_PASS",
  "source":read(Path(__file__).resolve(strict=True))[1],"descriptor":read(SEAL/"seal-inputs.json")[1],"manifest":manifest_row,
  "archive":archive_row,"transport":transport_row,"logical_tar":identity(tar_raw),"initial_budget":initial,"budget_before_this_receipt":before_receipt,
  "postchecked_original_inventory":before,"postchecked_original_files":123,
  "prior_complete_compile_custody":req["compile_custody_ready"],"original_native_execution":req["original_native_execution"],
  "original_subject_calls_preserved":{"GCC":1,"native":1,"HIA_compiler":0,"guest":0},
  "new_subject_calls":0,"all_input_bytes_and_modes_unchanged":True,
  "limits":"All four previous roots, the fresh seal root, two standalone originals, and all six pinned host executables are charged by complete physical path. Expanded TAR and pending writes are also charged. No real-time filesystem quota or hermetic SDK is claimed."}
 receipt_raw=serial(receipt)
 assert len(receipt_raw)<req["receipt_reserve_bytes"]
 receipt_row=save("custody.json",receipt_raw,len(tar_raw))
 complete=charge(0,len(tar_raw))
 assert retained()==before and inventory(ROOT)==native_before
 print(json.dumps({"status":receipt["status"],"archive":archive_row,"transport":transport_row,"manifest":manifest_row,"custody":receipt_row,"members":15,
  "physical_files":complete["physical_files"],"physical_bytes":complete["physical_bytes"],"expanded_tar_bytes":len(tar_raw),
  "total_charged":complete["total_charged"],"maximum":MAX_ALL,"new_subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
