from pathlib import Path
import base64,gzip,hashlib,io,json,os,stat,tarfile
TASK=Path("/tmp/heptakernel-crc32-8180-01")
QUAL=Path("/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored")
COMPILE_SEAL=Path("/tmp/heptakernel-crc32-seal-8180-01")
SEAL=Path("/tmp/heptakernel-crc32-native-seal-8180-01")
CAP=128*1024*1024
MAX=64*1024*1024
PINS=json.loads(r'''{"preflight":{"bytes":46279,"sha256":"7516ea5d1fdf0d2ace1cc90ada084553247278dbe63aa0b6568a80a44007bd8c","git_blob":"681c6fa6246c94dc664a33e8c1f655e87f4decf4"},"compile_custody":{"bytes":41438,"sha256":"af9b55a689782ee48963a54ff52eb2baf1876f5e1f9354e953fdce7d46c25f81","git_blob":"7d6c41086682ef4cc7db131b5f56bd968e4049cb"},"report":{"bytes":6789,"sha256":"01169ef8b5daf1efb95121d378820a1788c36f1937601536976dc55b14f208e4","git_blob":"c4ffff80c7ffc3bcb7e547d6036403097fa31f74"},"execution":{"bytes":8791,"sha256":"640dacc1385ec26127e48428cacdb720cd2624f3a8ec82c69bc64e009ce9c700","git_blob":"bd2a954088b70baa9493295e14654344e2b8f656"},"linked":{"bytes":1075,"sha256":"db5ff7bcd40bfdf64c4f891d35b2286198e5c633e1c90d6ab9b527db143e23f7","git_blob":"4b4687523a80cadad5dff7fa4c0bd8da81dfb9c3"},"linked_execution":{"bytes":1959,"sha256":"d194a0206aed9c9c066ff87770dce7df32b7bfa9ae45c7f6c4a140727f3b6681","git_blob":"21166ff66865a2f1c06d13e3c5a8e87f9999c462"}}''')
TOOLS=json.loads(r'''[{"requested":"/usr/bin/python3","path":"/usr/bin/python3.13","mode":493,"bytes":6832784,"sha256":"889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9","git_blob":"ee8afb83ea219b70c13b3ac69c4df11498b05fea"},{"requested":"/usr/bin/gcc","path":"/usr/bin/x86_64-linux-gnu-gcc-14","mode":493,"bytes":1162264,"sha256":"a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f","git_blob":"64bfade7b0b4c125a28c6a56b8c5acd951304923"},{"requested":"/usr/bin/as","path":"/usr/bin/x86_64-linux-gnu-as","mode":493,"bytes":795184,"sha256":"07dd8551ea0aa065975e4dddb8e1bb7dc308d12d54eca22c3858db79467c7cb9","git_blob":"0cc3fa31721487fe998f9278044c67b21a86b784"},{"requested":"/usr/bin/ld","path":"/usr/bin/x86_64-linux-gnu-ld.bfd","mode":493,"bytes":1861256,"sha256":"d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b","git_blob":"6d18c4bf72892c9c4b92ffa368da1353b696878a"},{"requested":"/usr/libexec/gcc/x86_64-linux-gnu/14/cc1","path":"/usr/libexec/gcc/x86_64-linux-gnu/14/cc1","mode":493,"bytes":34148896,"sha256":"02675980109a4a5496cddf67d5286de57942759edc830deaa525e36f9a2a0291","git_blob":"fc0affcd6175678b2097468c1e3f0c2a8c544626"},{"requested":"/usr/libexec/gcc/x86_64-linux-gnu/14/collect2","path":"/usr/libexec/gcc/x86_64-linux-gnu/14/collect2","mode":493,"bytes":422136,"sha256":"ea31a4cebd9df1b6428c463428d461ccecfe66c897936409d5b2cde0b3af9e27","git_blob":"c16a2296f6cfe626861aa0c9ff5683142df1f3b6"},{"requested":"/workspace/scratch/8180d1087e74/pmm-weight-build-entry-review-01/source/run_pmm_bitmap_weight_contained_ppid.py","path":"/workspace/scratch/8180d1087e74/pmm-weight-build-entry-review-01/source/run_pmm_bitmap_weight_contained_ppid.py","mode":420,"bytes":18313,"sha256":"5f999916efa1a710c293dd2a064b3f5b5867a45266ab5b2791d0aa178a69f49d","git_blob":"3a33f41f815cafc1950df46d5d1755093145ecba"},{"requested":"/workspace/scratch/8180d1087e74/pmm-weight-kernel-named-01/checkout/validation/pmm-bitmap-integrity-find-bit-local-8180/original/helpers/original-frame.py","path":"/workspace/scratch/8180d1087e74/pmm-weight-kernel-named-01/checkout/validation/pmm-bitmap-integrity-find-bit-local-8180/original/helpers/original-frame.py","mode":384,"bytes":24027,"sha256":"fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5","git_blob":"9db079c9cea596c818119c425f3d9ce5ee15a585"}]''')
def need(ok,message):
 if not ok: raise ValueError(message)
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()}
def read(p):
 s=p.lstat();need(stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_nlink==1 and s.st_size<=MAX,"ordinary bounded input")
 b=p.read_bytes();t=p.lstat()
 need((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns),"changed input")
 return b,{"path":str(p),"mode":stat.S_IMODE(s.st_mode),**identity(b)}
def inventory(root):
 need(root.resolve(strict=True)==root and not root.is_symlink(),"canonical root")
 out={}
 for p in sorted(root.rglob("*")):
  s=p.lstat();need(not p.is_symlink(),"no symbolic entry")
  if stat.S_ISREG(s.st_mode):out[p.relative_to(root).as_posix()]=read(p)[1]
  else:need(stat.S_ISDIR(s.st_mode),"no special file")
 return out
def write(p,b):
 need(len(b)<=MAX,"file cap")
 with p.open("xb") as f:f.write(b)
 p.chmod(0o600);need(read(p)[0]==b,"saved whole bytes")
 return read(p)[1]

def projection(row):
 return {k:row[k] for k in ("mode","bytes","sha256","git_blob")}
def pinned_json(path,pin):
 raw=read(path)[0];need(identity(raw)==pin,"fixed JSON bytes "+str(path))
 return raw,json.loads(raw)
def whole_inventory():
 all_rows={}
 for root in (TASK,QUAL,COMPILE_SEAL,SEAL):
  for row in inventory(root).values():
   need(row["path"] not in all_rows,"disjoint dedicated roots")
   all_rows[row["path"]]=row
 for expected in TOOLS:
  path=Path(expected["requested"]).resolve(strict=True)
  need(str(path)==expected["path"],"fixed canonical tool/helper path")
  raw,row=read(path);need(projection(row)==projection(expected),"complete tool/helper original bytes and mode")
  need(str(path) not in all_rows,"external file is outside dedicated roots")
  all_rows[str(path)]=row
 need(sum(x["bytes"] for x in all_rows.values())<=CAP,"whole physical budget")
 return all_rows
def main():
 os.umask(0o077)
 need(set(inventory(SEAL))=={"seal_saved_native.py"},"fresh native seal root")
 pre_raw,pre=pinned_json(TASK/"native-preflight.json",PINS["preflight"])
 old_raw,old=pinned_json(COMPILE_SEAL/"custody.json",PINS["compile_custody"])
 report_raw,report=pinned_json(TASK/"native-01/report.json",PINS["report"])
 execution_raw,execution=pinned_json(TASK/"original-native-execution.json",PINS["execution"])
 linked_raw,linked=pinned_json(TASK/"native-saved-byte-review.json",PINS["linked"])
 pinned_json(TASK/"native-saved-byte-review-execution.json",PINS["linked_execution"])
 before=whole_inventory()
 for path,row in pre["inventory_before_this_receipt"].items():
  need(path in before and projection(before[path])==projection(row),"all 95 preflight input files unchanged")
 need(len(pre["inventory_before_this_receipt"])==95,"fixed preflight inventory count")
 need(report["status"]=="NATIVE_BYTE_SEMANTICS_PASS" and len(report["commands"])==2,"complete native report")
 need(report["inputs_and_native_unchanged"] is True and report["new_hia_compilations"]==report["new_guest_entries"]==0,"scope")
 need(execution["terminal"]["exit_code"]==0 and json.loads(execution["original_poll_results"][-1]["output"])==report,"original exact terminal output")
 need(execution["terminal"]["session_id"]==19476 and execution["replayed_calls"]==0,"single original session")
 image_raw=read(TASK/"native-01/crc32-native")[0]
 need(identity(image_raw)==report["native"]==linked["native"],"whole original native image")
 need(linked["status"]=="COMPLETE_LINKED_TEXT_AND_METADATA_PASS" and linked["whole_HIA_text"]["bytes"]==4735 and linked["complete_metadata"]["bytes"]==992 and linked["external_relocations"]==0,"reviewed linked-byte result")
 need(linked["whole_HIA_text"]==report["canonical_object"]["text"] and linked["complete_metadata"]==report["canonical_object"]["metadata"],"whole canonical text and metadata binding")
 for label,command in zip(("gcc-build","native"),report["commands"]):
  need(command["label"]==label and command["exit_code"]==0 and command["timeout_seconds"]==60,"two original command results")
  out=read(TASK/("native-01/"+label+".stdout"))[0];err=read(TASK/("native-01/"+label+".stderr"))[0]
  need(identity(out)==command["stdout"] and identity(err)==command["stderr"] and not err,"complete original streams")
  need(command["cleanup"]["closed"] is True and command["cleanup"]["signals"]==[] and command["cleanup"]["reaped"]==[],"original closed ownership receipt")
  if label=="gcc-build":need(not out,"original GCC stdout empty")
  else:need(json.loads(out)==report["result"],"complete original native result")
 need(report["final_cleanup"]["closed"] is True and report["final_cleanup"]["signals"]==report["final_cleanup"]["reaped"]==[],"final original closure")
 expected={"attempts":49065,"exports":3,"ordinary_lengths":74,"patterns":4,"seeds":7,"placements":3,"single_byte_values":256,"vector_cases":3865,"ordinary_calls":34785,"streaming_calls":14238,"streaming_splits":7119,"ffi_zero_calls":42,"linux_reference_calls":11847,"polynomial_calls":18966,"input_bytes":5607711,"known_raw_answers":3,"page_size":4096,"capacity":8192,"whole_buffer_bytes_compared":401596416,"guest_entries":0}
 for k,v in expected.items():need(report["result"][k]==v,"exact complete native counts "+k)
 task_inventory=inventory(TASK)
 for relative,row in old["task_inventory"].items():
  need(relative in task_inventory and projection(task_inventory[relative])==projection(row),"27 original compilation files unchanged")
 need(len(old["task_inventory"])==27 and inventory(QUAL)==old["qualification_inventory"],"whole original qualification unchanged")
 delta={name:row for name,row in task_inventory.items() if name not in old["task_inventory"]}
 members=[{"name":"task/"+name,"source_path":row["path"],**projection(row)} for name,row in delta.items()]
 script_raw,script_row=read(SEAL/"seal_saved_native.py")
 members.append({"name":"sealing/seal_saved_native.py","source_path":script_row["path"],**projection(script_row)})
 need(1<=len(members)<=96 and len({x["name"] for x in members})==len(members),"bounded unique delta members")
 physical_before=sum(x["bytes"] for x in before.values())
 need(physical_before+16*1024*1024<=CAP,"bounded packaging and receipt allowance")
 stream=io.BytesIO()
 with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as tar:
  for member in members:
   raw,row=read(Path(member["source_path"]))
   need(projection(row)==projection(member),"whole member stable")
   entry=tarfile.TarInfo(member["name"]);entry.size=len(raw);entry.mode=member["mode"];entry.uid=entry.gid=0;entry.uname=entry.gname="";entry.mtime=0
   tar.addfile(entry,io.BytesIO(raw))
 tar_raw=stream.getvalue();need(len(tar_raw)<=MAX,"TAR bound")
 packed=io.BytesIO()
 with gzip.GzipFile(fileobj=packed,mode="wb",mtime=0,filename="") as f:f.write(tar_raw)
 archive=packed.getvalue()
 decoded=gzip.decompress(archive);need(decoded==tar_raw,"whole gzip CRC and exact TAR bytes")
 with tarfile.open(fileobj=io.BytesIO(decoded),mode="r:") as tar:
  entries=tar.getmembers();need(len(entries)==len(members),"complete TAR count")
  for entry,expected_member in zip(entries,members):
   need(entry.isfile() and entry.name==expected_member["name"] and entry.mode==expected_member["mode"] and entry.uid==entry.gid==entry.mtime==0 and entry.uname==entry.gname=="","exact original member header")
   raw=tar.extractfile(entry).read();need(identity(raw)=={k:expected_member[k] for k in ("bytes","sha256","git_blob")},"complete recovered member bytes")
 b64=base64.b64encode(archive)+b"\n"
 need(base64.b64decode(b64)==archive,"canonical complete B64 inverse")
 need(physical_before+len(archive)+len(b64)+len(tar_raw)+4*1024*1024<=CAP,"whole physical, both transports, inflated TAR, receipt reserve")
 archive_row=write(SEAL/"new-originals.tar.gz",archive);b64_row=write(SEAL/"new-originals.tar.gz.b64",b64)
 need(read(SEAL/"new-originals.tar.gz")[0]==base64.b64decode(read(SEAL/"new-originals.tar.gz.b64")[0]),"durable whole transport readback")
 after=whole_inventory()
 for path,row in before.items():need(path in after and after[path]==row,"all physical originals and six tools unchanged after archive")
 custody={"schema":"heptakernel.crc32-native-complete-custody.v1","status":"COMPLETE_NEW_ORIGINAL_BYTES_PRESERVED",
  "original_report":identity(report_raw),"original_terminal":identity(execution_raw),"native":identity(image_raw),"linked_saved_byte_review":identity(linked_raw),
  "prior_compile_custody":identity(old_raw),"prior_compile_archive":old["archive"],"prior_compile_base64":old["base64_transport"],
  "prior_compile_files_not_duplicated":27,"prior_qualification_files_not_duplicated":49,"preflight_inventory_unchanged_files":95,
  "original_tool_and_helper_rows":[after[x["path"]] for x in TOOLS],"all_six_host_tools_and_two_helpers_whole_bytes_and_modes_unchanged":True,
  "whole_before_inventory":before,"whole_after_inventory_before_custody":after,"complete_task_inventory":task_inventory,"new_task_members":delta,
  "archive":archive_row,"base64_transport":b64_row,"inflated_tar":identity(tar_raw),"members":members,"member_count":len(members),"member_payload_bytes":sum(x["bytes"] for x in members),
  "complete_gzip_crc_tar_headers_modes_all_member_bytes_and_base64_inverse_checked":True,"all_original_inputs_and_outputs_preserved":True,
  "budget":{"maximum_total_bytes":CAP,"maximum_member_bytes":MAX,"maximum_archive_members":96,"charged_roots":[str(TASK),str(QUAL),str(COMPILE_SEAL),str(SEAL)],
   "external_charged_files":[x["path"] for x in TOOLS],"physical_before_custody_bytes":sum(x["bytes"] for x in after.values()),
   "inflated_TAR_also_charged_bytes":len(tar_raw),"custody_reserve_bytes":4*1024*1024,
   "scope":"Whole recorded physical files plus conservative admission allowances; not a realtime filesystem quota or a hermetic host SDK claim."},
  "actual_original_compiler_calls":2,"actual_GCC_calls":1,"actual_native_calls":1,"actual_guest_calls":0,"new_subject_calls_in_this_sealer":0,
  "scope":"Native component evidence and complete saved-byte linkage. Kernel stack, live guest and full Linux acceptance remain unproved."}
 custody_raw=(json.dumps(custody,indent=2,sort_keys=True)+"\n").encode();need(len(custody_raw)<=4*1024*1024,"receipt reserve")
 custody_row=write(SEAL/"custody.json",custody_raw)
 final=whole_inventory()
 need(sum(x["bytes"] for x in final.values())+len(tar_raw)<=CAP,"final complete physical plus inflated TAR")
 print(json.dumps({"status":custody["status"],"archive":archive_row,"base64":b64_row,"custody":custody_row,"members":len(members),
  "physical_files":len(final),"physical_bytes":sum(x["bytes"] for x in final.values()),"including_inflated_tar_bytes":sum(x["bytes"] for x in final.values())+len(tar_raw),
  "new_subject_calls":0},sort_keys=True))
if __name__=="__main__":main()
