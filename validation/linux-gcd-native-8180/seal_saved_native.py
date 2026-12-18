from pathlib import Path
import base64,gzip,hashlib,io,json,os,stat,tarfile
TASK=Path("/tmp/heptakernel-gcd-8180-recovered-01")
QUAL=Path("/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored")
SEAL=Path("/tmp/heptakernel-gcd-recovered-native-seal-8180-01")
CAP=128*1024*1024
MAX=64*1024*1024
PINS=json.loads(r'''{"preflight":{"bytes":87069,"sha256":"2aa98204acd8c48a4fc39c8ae6bde877df2fb947673bc491a7b3e9e813e21b7b","git_blob":"f373b988fa17ee35d065c2ef4f76d3f7d64b3253"},"recovery":{"bytes":54787,"sha256":"2e72d20bc51b9a6991ddfd91e4c3d6493d58c222e585bde77a97358ca04ce347","git_blob":"e916f7f1534aac55797126651fb35058577cac07"},"report":{"bytes":6438,"sha256":"bcefc05bfd1604fc4bc0a289aaa4b2fa42886ff4231997b05d2757714f58f8d0","git_blob":"64cb408abb3f2cdb0700bdcb14eb72a62401b862"},"execution":{"bytes":5806,"sha256":"f321d0b882d5b1da2b487ca07934df4a3294414b62a0d0d12bd2aac366d5794f","git_blob":"eccbcd3a218e17496aa47715476222f2e5bab846"},"initial":{"bytes":131,"sha256":"294ef50f32704e6bfb9237379464143cf6513e6c6685d49dd7d131597d6570c3","git_blob":"0fcaaa7c3f1534e04d5e25f1a44304eb886ed7c3"},"ROOT_review":{"bytes":1752,"sha256":"12e3194ebadffc037469ab801ca4898b0f529c4a8f02da4ea1722611d380f135","git_blob":"7ae98783f2ac90d7cd15a560c9789d37a94de30d"},"linked":{"bytes":999,"sha256":"442d13b8d7356591a026cebd2a55daebdf6fa04a3844e2d70e9717300a4d96b6","git_blob":"5b14b2b9a7b58869067f0ce63cfb3f41f0d9449b"},"linked_execution":{"bytes":2156,"sha256":"74e20447a03e50e015b0270a4de58c3a913820ebbd9f86c02ee3f7137624bc52","git_blob":"464b7add66f85d02850f11bd992bb7b68b20056b"}}''')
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
 for root in (TASK,QUAL,SEAL):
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
 recovery_raw,recovery=pinned_json(TASK/"data-restoration.json",PINS["recovery"])
 report_raw,report=pinned_json(TASK/"native-01/report.json",PINS["report"])
 execution_raw,execution=pinned_json(TASK/"root-native-final-terminal.json",PINS["execution"])
 initial_raw,initial=pinned_json(TASK/"root-native-initial-terminal.json",PINS["initial"])
 ROOT_review_raw,ROOT_review=pinned_json(TASK/"root-native-plan-review.json",PINS["ROOT_review"])
 linked_raw,linked=pinned_json(TASK/"native-saved-byte-review.json",PINS["linked"])
 pinned_json(TASK/"native-saved-byte-review-execution.json",PINS["linked_execution"])
 before=whole_inventory()
 for path,row in pre["inventory_before_this_receipt"].items():
  need(path in before and projection(before[path])==projection(row),"all 103 preflight input files unchanged")
 need(len(pre["inventory_before_this_receipt"])==103,"fixed preflight inventory count")
 need(report["status"]=="NATIVE_ARITHMETIC_SEMANTICS_PASS" and len(report["commands"])==2,"complete native report")
 need(report["inputs_and_native_unchanged"] is True and report["new_hia_compilations"]==report["new_guest_entries"]==0,"scope")
 need(execution["exit_code"]==0 and json.loads(execution["output"])==report,"original exact terminal output")
 need(initial["chunk_id"]=="be9033" and initial["session_id"]==11038 and execution["chunk_id"]=="f8249a","ROOT original initial session and terminal")
 image_raw=read(TASK/"native-01/gcd-native")[0]
 need(identity(image_raw)==report["native"]==linked["native"],"whole original native image")
 need(linked["status"]=="COMPLETE_LINKED_TEXT_AND_METADATA_PASS" and linked["whole_HIA_text"]["bytes"]==2803 and linked["complete_metadata"]["bytes"]==352 and linked["external_relocations"]==0,"reviewed linked-byte result")
 need(linked["whole_HIA_text"]==report["canonical_object"]["text"] and linked["complete_metadata"]==report["canonical_object"]["metadata"],"whole canonical text and metadata binding")
 for label,command in zip(("gcc-build","native"),report["commands"]):
  need(command["label"]==label and command["exit_code"]==0 and command["timeout_seconds"]==60,"two original command results")
  out=read(TASK/("native-01/"+label+".stdout"))[0];err=read(TASK/("native-01/"+label+".stderr"))[0]
  need(identity(out)==command["stdout"] and identity(err)==command["stderr"] and not err,"complete original streams")
  need(command["cleanup"]["closed"] is True and command["cleanup"]["signals"]==[] and command["cleanup"]["reaped"]==[],"original closed ownership receipt")
  if label=="gcc-build":need(not out,"original GCC stdout empty")
  else:need(json.loads(out)==report["result"],"complete original native result")
 need(report["final_cleanup"]["closed"] is True and report["final_cleanup"]["signals"]==report["final_cleanup"]["reaped"]==[],"final original closure")
 expected={"status":"PASS","pairs":122294,"attempts":244588,"returns":244588,"linux_checks":244588,"oracle_checks":244588,"small_checks":65536,"small_candidates":11152000,"zero_pairs":891,"both_zero_pairs":2,"coprime_pairs":69690,"max_euclid_steps":92,"groups":[65536,36100,15445,1024,4096,93],"fingerprint":"fb3719dfd470d474"}
 for k,v in expected.items():need(report["result"][k]==v,"exact complete native counts "+k)
 task_inventory=inventory(TASK)
 baseline={Path(path).relative_to(TASK).as_posix():row for path,row in pre["inventory_before_this_receipt"].items() if Path(path).is_relative_to(TASK)}
 baseline["native-preflight.json"]=read(TASK/"native-preflight.json")[1]
 need(len(baseline)==47,"47 recovered task and plan files before native")
 for relative,row in baseline.items():
  need(relative in task_inventory and projection(task_inventory[relative])==projection(row),"all 47 baseline task files unchanged")
 qualified={Path(path).relative_to(QUAL).as_posix():row for path,row in recovery["original_qualification_inventory"].items()}
 need(len(qualified)==49 and inventory(QUAL)==qualified,"whole original qualification unchanged")
 need(recovery["restored_data_file_count"]==35 and recovery["historical_original_archive_status"]=="NOT_COMPLETED","recovery is not original-scene custody")
 delta={name:row for name,row in task_inventory.items() if name not in baseline}
 need(set(delta)=={"native-01/gcc-build.stdout","native-01/gcc-build.stderr","native-01/native.stdout","native-01/native.stderr","native-01/gcd-native","native-01/report.json","root-native-initial-terminal.json","root-native-final-terminal.json","root-native-plan-review.json","native-saved-byte-review.json","native-saved-byte-review-execution.json"},"complete exact eleven new task files")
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
 custody={"schema":"heptakernel.gcd-recovered-native-complete-custody.v1","status":"COMPLETE_NEW_ORIGINAL_BYTES_PRESERVED",
  "original_report":identity(report_raw),"original_terminal":identity(execution_raw),"native":identity(image_raw),"linked_saved_byte_review":identity(linked_raw),
  "original_initial_terminal":identity(initial_raw),"original_ROOT_plan_review":identity(ROOT_review_raw),
  "prior_data_recovery":identity(recovery_raw),"prior_compile_checkpoint_git_blob":"a4d2681447e6f0008c88fd71b3dde9331fc7db43",
  "historical_original_37_member_archive_status":"NOT_COMPLETED; no recovered copy is claimed to recreate the original physical scene.",
  "prior_recovered_data_files_not_duplicated":35,"prior_task_baseline_files_not_duplicated":47,"prior_qualification_files_not_duplicated":49,"preflight_inventory_unchanged_files":103,
  "original_tool_and_helper_rows":[after[x["path"]] for x in TOOLS],"all_six_host_tools_and_two_helpers_whole_bytes_and_modes_unchanged":True,
  "whole_before_inventory":before,"whole_after_inventory_before_custody":after,"complete_task_inventory":task_inventory,"new_task_members":delta,
  "archive":archive_row,"base64_transport":b64_row,"inflated_tar":identity(tar_raw),"members":members,"member_count":len(members),"member_payload_bytes":sum(x["bytes"] for x in members),
  "complete_gzip_crc_tar_headers_modes_all_member_bytes_and_base64_inverse_checked":True,"all_original_inputs_and_outputs_preserved":True,
  "budget":{"maximum_total_bytes":CAP,"maximum_member_bytes":MAX,"maximum_archive_members":96,"charged_roots":[str(TASK),str(QUAL),str(SEAL)],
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
