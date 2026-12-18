from pathlib import Path
import base64,hashlib,io,json,lzma,os,stat,tarfile
ROOT=Path("/tmp/heptakernel-reciprocal-8180-01")
SEAL=Path("/tmp/heptakernel-reciprocal-compile-seal-8180-02")
OLD_QUALIFICATION=Path("/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored")
FROZEN=json.loads('{"files":[{"bytes":4623,"git_blob":"742cb1232cfc7e753450bb3c858e2be7848b2f99","mode":384,"path":"check_saved_compile.py","sha256":"f619e8663943c488314af08e6dd13781033033d7d9a84f4c7127dc20d906b6a2"},{"bytes":0,"git_blob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","mode":384,"path":"compile-01/compile-1.stderr","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"bytes":3320,"git_blob":"cc141ae072cc46a4cc88fa4b33abed5ab6a738db","mode":384,"path":"compile-01/compile-1.stdout","sha256":"e43bc8161b8ae8cdc05ca955a8918b61c31f4480f462824a5d4940de42b1f696"},{"bytes":0,"git_blob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","mode":384,"path":"compile-01/compile-2.stderr","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"bytes":3320,"git_blob":"cc141ae072cc46a4cc88fa4b33abed5ab6a738db","mode":384,"path":"compile-01/compile-2.stdout","sha256":"e43bc8161b8ae8cdc05ca955a8918b61c31f4480f462824a5d4940de42b1f696"},{"bytes":810457,"git_blob":"56a78bd57f33313b8ecbec3a87cf10794940956f","mode":320,"path":"compile-01/compiler","sha256":"58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"},{"bytes":3320,"git_blob":"cc141ae072cc46a4cc88fa4b33abed5ab6a738db","mode":384,"path":"compile-01/reciprocal.o","sha256":"e43bc8161b8ae8cdc05ca955a8918b61c31f4480f462824a5d4940de42b1f696"},{"bytes":2310,"git_blob":"90b9840b5ebdd040c4e4e516f5a360dd5946a05e","mode":420,"path":"compile-01/report.json","sha256":"407537a582674e48f2e2cf5d759edb71a0230d53165e0337983b889afe1bd60a"},{"bytes":4457,"git_blob":"b57a21246c9ad3c9f1d84fdbc4eb668d2ef7c13d","mode":384,"path":"compile-method-relation.json","sha256":"0a2a09e99dfc736125df81494a590f7ca66e2e4b7025f2a40c9dd6b015a2d775"},{"bytes":11536,"git_blob":"d46e515a20c8c22b168f361f254b91190f4b430f","mode":384,"path":"compile-preflight-inputs.json","sha256":"9501e5201759aae8630cca8fa9d1b15ee61d0cc6b6579f3c8e9d6ecfcb795d90"},{"bytes":8257,"git_blob":"bcc2717135942c95e70d50adb8dec8c011d194d4","mode":384,"path":"compile-request.json","sha256":"5c81fd021c696c51fe1fa5d9a1dc4a4ddd9227712aebfec7efba7534b3f5420f"},{"bytes":4535,"git_blob":"a71acb6499bff930752fe36146f47dc6c1e8d2b3","mode":384,"path":"compile_once.py","sha256":"088856552716ab89e7bf2e38d4bb231a9bdf67c546eeeb8c23902ac71f19c539"},{"bytes":24027,"git_blob":"9db079c9cea596c818119c425f3d9ce5ee15a585","mode":384,"path":"inputs/original-frame.py","sha256":"fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5"},{"bytes":4574,"git_blob":"6f3ab35e4787065f95d0dfd61278d85d70fa796e","mode":384,"path":"inputs/original-generic-compile.py","sha256":"b9fc53f31248f040dd18c491e32d65648142c0a22cbe604d60bb6ca7b8437e86"},{"bytes":9957,"git_blob":"58a25b0f4cd94a63c7c94e5b5b7214891d4ca82b","mode":384,"path":"inputs/original-generic-preflight.py","sha256":"c85ef8b07ccb07355e7782e2835241930944e9cf816593027f936d1dc319aaa6"},{"bytes":4600,"git_blob":"eff39f0f4c85c08c7c181a13e4ec802dcf933fbb","mode":384,"path":"inputs/original-lcm-canonical.py","sha256":"050e795f13bb69353745c842123754b2ac1e836fae4b70d7ddcb00580093d5d4"},{"bytes":12964,"git_blob":"d8bca4e384197d3a846089f73918de9a10b160aa","mode":384,"path":"inputs/original49-reference.json","sha256":"7e5e3999649c1799f62a145a8670e68d9fc4351ac44cda190df6030f53a8cdc3"},{"bytes":897,"git_blob":"c034c76550a837b5408fbd6481da59fbdcd14fce","mode":384,"path":"object-review/metadata.b64","sha256":"395dbdd1b13a5ffc2f221b8721a9ff3ca40e1886b42c8981dd3ab0693ff8eb79"},{"bytes":4429,"git_blob":"5eed8c3e26c5f921f116720098791b064e6ecdb5","mode":384,"path":"object-review/reciprocal.o.b64","sha256":"75c9662245ebb2c751ada05da18fc9d9e4dfc0db7476042796dcbd20b1e6dd42"},{"bytes":2722,"git_blob":"0c3aa77208297ff7278f49385dfc9216459260f9","mode":384,"path":"object-review/report.json","sha256":"1f49b8720be307561553b6536137d55e93eaebf4f7edb1acf9a6e1ebff10d572"},{"bytes":2433,"git_blob":"69c7f67e4c69da011eddc03ddbd50f448864d3c4","mode":384,"path":"object-review/text.b64","sha256":"8c09137f35ea63149c13cabf01aaedb6584e2f617bccfd1b7ee7d6c8aae3eb6e"},{"bytes":10127,"git_blob":"e09f51274b8e8b3319da09bed7dc5c73f5f70e41","mode":384,"path":"preflight_compile.py","sha256":"f9441c4a69d67e1eddf0dd6c13cea063412937749e1c2ca740076aba68b3e699"},{"bytes":80506,"git_blob":"6c1d4207f62f22d1be4f029eb1e3eda387e65888","mode":384,"path":"reciprocal-compile-preflight.json","sha256":"dc0ed90e49c1c76883bf5d703446daa44aa45e3bee5a7c3aac91ac1d22e75a76"},{"bytes":4621,"git_blob":"107d8a7d5f97aa32790531665114ba4903b15a0b","mode":384,"path":"root-compile-execution.json","sha256":"76cd8bef4d6608b48eb7260bb3ad9a6221e04319fc761bf3f469b5adad646b0b"},{"bytes":5867,"git_blob":"8bfec8d8120e23dfe508fa66f887da16076bdda8","mode":384,"path":"source/compatibility/linux-reciprocal-abi.json","sha256":"89d3013fd0334f96a4d995e898bc4b5f315878346ac64e9fcf70136a1ad4c77c"},{"bytes":20024,"git_blob":"3f4d5c9340eb5d83c65970fc6f8f78816c6685ea","mode":384,"path":"source/compatibility/linux-reciprocal-source-relation.json","sha256":"74de523416602a25f7007855fa56492109cdcd1b6300bde34e6440287bf0fa10"},{"bytes":9775,"git_blob":"786fd00d3dc65861288ebeb79803849b961f2ee3","mode":384,"path":"source/docs/linux-reciprocal.md","sha256":"5ac20fc511457f29988ba623747f7a5395850a04ce1499a298310e41bf1ae761"},{"bytes":3094,"git_blob":"43aa0429f075ca68dba7953ecfd77115db1875a3","mode":384,"path":"source/src/linux_reciprocal.hepta.in","sha256":"315a6fd7aec1c5eb3f60984f8d0781c9dd133c2fddce21282016bdb4de4788ef"},{"bytes":7874,"git_blob":"e4bac98b65d6498d89c965e3e24fdc514139238f","mode":384,"path":"source/tests/linux_reciprocal_native.c","sha256":"a84753f89400f0647e6132b79192722d10c0bbdaec6ac08b338681b27538d5c3"},{"bytes":2029,"git_blob":"d4005f13fa943b89b18a1d009743d774e943fd62","mode":384,"path":"source/tests/linux_reciprocal_reference.h","sha256":"4b568803e14080b934ad3e3c210b8f51dbd9a647446de4093d04b430f2e44ea0"},{"bytes":3602,"git_blob":"a8b49c65a993f8da9ae9a4479b198a7807b19f0e","mode":384,"path":"source/validation/linux-reciprocal-source-8180/arithmetic-data-result.json","sha256":"fb53e907986aadff5c83306d50d9be3230860da933f84537887673b4d5d16d67"},{"bytes":1345,"git_blob":"c9e7e99d4a6f12efed28b3ce56b7828c6af10c5b","mode":384,"path":"source/validation/linux-reciprocal-source-8180/expected-metadata.hex","sha256":"6b9078d8a3a1da484b3a35c353619db8522c5d26bed628c20f5e6fdd9135a5ff"},{"bytes":435,"git_blob":"117a7cd5caa6f1babff86c662bdbccd1238eb0bd","mode":384,"path":"source/validation/linux-reciprocal-source-8180/expected-native.stdout","sha256":"cd9196de8c24fa28938349f7d3ca2bae1c92e682bfc5cc787b3a9849119dee34"},{"bytes":5401,"git_blob":"979598da2c8e97d1260872a33aab0c16edef2a23","mode":384,"path":"source/validation/linux-reciprocal-source-8180/fixture-arithmetic.js","sha256":"edb96f6c9c0f1becaedcd3e60139ec5cc8b2c28301064f300d8a51fe530afadc"},{"bytes":5867,"git_blob":"a972326d5b024463f837fb71ea75a1b928c50fe9","mode":384,"path":"source/validation/linux-reciprocal-source-8180/history/initial-abi.json","sha256":"ec519b87bd7288bdd3e9e1f6947ac4b9884f3062f6b7f36cf7bf5031cfd9244d"},{"bytes":9208,"git_blob":"5b715e490253770a864e9fb4965fa09a229f6282","mode":384,"path":"source/validation/linux-reciprocal-source-8180/history/initial-documentation.md","sha256":"0370c856ea6494de88a2f5654d5ef07e7cafe17a13ba657207aa981c0ec99661"},{"bytes":1345,"git_blob":"086819b6f322378243d89743abf9fda3d9b53282","mode":384,"path":"source/validation/linux-reciprocal-source-8180/history/initial-expected-metadata.hex","sha256":"03103b722efca5ffb36f18ef419ccdf238a0a57c1068370c815406bcc2838961"},{"bytes":8666,"git_blob":"efb6e40d636f26191d68a3924cd4d848478ed143","mode":384,"path":"source/validation/linux-reciprocal-source-8180/history/initial-source-READY.json","sha256":"453213e05eb86ae8e29bc2c25ed3922aa1cfe05f0ebd3c8169ffe8b08f42fd1d"},{"bytes":502,"git_blob":"2eaa4b204682bd19469473ee607464deb487e0cc","mode":384,"path":"source/validation/linux-reciprocal-source-8180/initial-count-check-error.json","sha256":"44a04b3bce6b737f55d6fd43c7bcf3a9816a29dbf3ae10e0e188b0c9a9ec3cc7"},{"bytes":5401,"git_blob":"97eb61dce3d59e93fc85e6a8df70e6f7eba606ff","mode":384,"path":"source/validation/linux-reciprocal-source-8180/initial-count-check-method.js","sha256":"edc30778288ea145c15d94b7b0c7211ff71957456d55cea1064fa3670c033f6c"},{"bytes":3749,"git_blob":"cbeaa6bcb5c7efdb3d550ba6b5a8a4f6c8bbafc3","mode":384,"path":"source/validation/linux-reciprocal-source-8180/metadata-prediction-correction.json","sha256":"93d49c688da26639f2cb6a81c2fb23bfaf1acb21730b502557386f77b56107d8"},{"bytes":781,"git_blob":"8eed3437edb95c1c4b2427efdec726e60847175f","mode":384,"path":"source/validation/linux-reciprocal-source-8180/reference/linux/include/asm-generic/bitops/fls.h","sha256":"2a71e4c1b26cf8f4e186cea28779625b42d7ecf425a521ee974ef61c30fdd5ba"},{"bytes":6173,"git_blob":"25e7b4b58dcf55a395b9db72e01f2cd220da58a0","mode":384,"path":"source/validation/linux-reciprocal-source-8180/reference/linux/include/asm-generic/div64.h","sha256":"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"},{"bytes":3356,"git_blob":"585ce89c0f336d0d5ab6895be6ccf9fe1b0a1c02","mode":384,"path":"source/validation/linux-reciprocal-source-8180/reference/linux/include/linux/reciprocal_div.h","sha256":"617d09a170e68e5d427da8ae30860cd9f2f2504ab5265ac5050bea7f61aa6961"},{"bytes":1513,"git_blob":"6cb4adbb81d27b497d91e538c46cf1359fdbb051","mode":384,"path":"source/validation/linux-reciprocal-source-8180/reference/linux/lib/math/reciprocal_div.c","sha256":"a0e97e0360905b87dc3d7e7d50fe3c4194404724f34ad45abaa29f62ebfb7e4a"},{"bytes":10705,"git_blob":"dae97f4aca4b938bf3ad084fc10ef71bd501ccbc","mode":384,"path":"source-input-catalog.json","sha256":"d19d2c7f155d130e48bf896073ae7ddae026f089844da7d42d93d9f07771a1c8"},{"bytes":9959,"git_blob":"20b0791b1f38574346fc97dee805db81885efa07","mode":384,"path":"source-materialization.json","sha256":"44b5653b98c1de464c5b34e40b06dd92863b928ff9648a91273dc2ca2ff9fe0f"}],"canonical_receipt":{"path":"canonical-execution.json","bytes":2584,"sha256":"86c5ecf14946b12846d032ddfc5357d22d84f40ecbe71a727ada3c7438f11014","git_blob":"0a3c17ce6cf798003225d5ddcfc814dd59a04eaf","mode":384}}')
CAP=128*1024*1024
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def read(path):
 a=path.lstat();assert stat.S_ISREG(a.st_mode) and not path.is_symlink() and a.st_nlink==1
 assert a.st_size<=64*1024*1024
 raw=path.read_bytes();b=path.lstat()
 assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
 return raw,{"path":str(path),"mode":stat.S_IMODE(a.st_mode),**identity(raw)}
def write(path,raw):
 with path.open("xb") as f:assert f.write(raw)==len(raw)
 path.chmod(0o600);assert read(path)[0]==raw
def fixed(row):return {k:row[k] for k in ("bytes","sha256","git_blob","mode")}
os.umask(0o077)
assert ROOT.resolve(strict=True)==ROOT and not SEAL.exists() and not SEAL.is_symlink()
receipt=ROOT/"canonical-execution.json"
assert identity(read(receipt)[0])=={k:FROZEN["canonical_receipt"][k] for k in ("bytes","sha256","git_blob")}
receipt.chmod(0o600)
wanted={r["path"]:r for r in FROZEN["files"]+[FROZEN["canonical_receipt"]]}
assert len(wanted)==48
snapshot={};dirs=[]
for path in [ROOT]+sorted(ROOT.rglob("*")):
 assert not path.is_symlink()
 rel="." if path==ROOT else path.relative_to(ROOT).as_posix()
 if path.is_dir():
  dirs.append({"path":rel,"mode":stat.S_IMODE(path.lstat().st_mode)})
 else:
  raw,row=read(path);assert rel in wanted and fixed(row)==fixed(wanted[rel])
  row["path"]=rel;snapshot[rel]=(raw,row)
assert set(snapshot)==set(wanted)
python=Path("/usr/bin/python3").resolve(strict=True);pyraw,pyrow=read(python)
assert identity(pyraw)=={"bytes":6832784,"sha256":"889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9","git_blob":"ee8afb83ea219b70c13b3ac69c4df11498b05fea"}
qualification_status={"status":"NOT_RECHECKED_AFTER_ENVIRONMENT_CHANGE","path":str(OLD_QUALIFICATION),
 "path_exists_at_seal":OLD_QUALIFICATION.exists(),"expected_files":49,"expected_bytes":9995714,
 "historical_postcheck":{"chunk_id":"8bca4c","report":"2abdb8356a836d97e3c056715fabcf3da6c6988c"},
 "ROOT_reported_environment_read_chunk":"cdb111",
 "scope":"Original qualification reference and previous real checks are preserved in this archive; no current shared49 byte/mode or scene continuity claim is made."}
members=[];buffer=io.BytesIO()
with tarfile.open(fileobj=buffer,mode="w",format=tarfile.PAX_FORMAT) as tar:
 for row in dirs:
  path=ROOT if row["path"]=="." else ROOT/row["path"]
  info=tar.gettarinfo(str(path),arcname=row["path"]);info.mode=stat.S_IMODE(info.mode)
  assert info.isdir() and info.mode==row["mode"]
  tar.addfile(info);members.append({"path":row["path"],"kind":"directory","mode":info.mode})
 for name,(raw,row) in sorted(snapshot.items()):
  info=tar.gettarinfo(str(ROOT/name),arcname=name);info.mode=stat.S_IMODE(info.mode)
  assert info.isfile() and info.mode==row["mode"] and info.size==len(raw)
  tar.addfile(info,io.BytesIO(raw));members.append({"path":name,"kind":"file",**{k:row[k] for k in ("mode","bytes","sha256","git_blob")}})
tar_raw=buffer.getvalue()
with tarfile.open(fileobj=io.BytesIO(tar_raw),mode="r:") as tar:
 actual=tar.getmembers();assert len(actual)==len(members)
 for member,want in zip(actual,members):
  assert member.name==want["path"] and member.mode==want["mode"]
  if want["kind"]=="directory":assert member.isdir()
  else:
   assert member.isfile();raw=tar.extractfile(member).read()
   assert identity(raw)=={k:want[k] for k in ("bytes","sha256","git_blob")}
compressed=lzma.compress(tar_raw,format=lzma.FORMAT_XZ,preset=6)
assert lzma.decompress(compressed)==tar_raw and len(compressed)<=16*1024*1024
encoded=base64.b64encode(compressed)+b"\n"
assert base64.b64decode(encoded,validate=False)==compressed and len(encoded)<=24*1024*1024
SEAL.mkdir(mode=0o700);(SEAL/"transport").mkdir(mode=0o700)
write(SEAL/"compile-scene.tar.xz",compressed);write(SEAL/"compile-scene.tar.xz.b64",encoded)
parts=[]
for index,start in enumerate(range(0,len(encoded),24000),1):
 raw=encoded[start:start+24000];name="transport/part-"+str(index).zfill(3)+".b64"
 write(SEAL/name,raw);parts.append({"path":name,**identity(raw),"mode":384})
assert b"".join(read(SEAL/r["path"])[0] for r in parts)==encoded
for name,(raw,row) in snapshot.items():
 now,actual=read(ROOT/name);assert now==raw and fixed(actual)==fixed(row)
assert read(python)[0]==pyraw
manifest={"schema":"heptakernel.reciprocal-retained-compile-scene-archive.v1","status":"COMPLETE_RETAINED_TASK_BYTES_AND_MODES_ARCHIVED",
 "root":str(ROOT),"seal_root":str(SEAL),"files":48,"directories":len(dirs),"members":members,"member_count":len(members),
 "preserved_prior_data_failure":{"bytes":893,"sha256":"b3d47d5d8ddc3fd11f782faf3a37a98e02aa98d90500f5dd6333126d1f79aae0","git_blob":"6bb136f69215e187e7f26f6d0e0b33ad9ab97eb4"},
 "mode_adapter_correction":"TarInfo.mode from gettarinfo includes file type bits. S_IMODE selects the actual TAR permission field before comparing/serializing; original file bytes and permission modes are unchanged.",
 "uncompressed_tar":identity(tar_raw),"archive":{"path":"compile-scene.tar.xz",**identity(compressed),"mode":384},
 "complete_base64":{"path":"compile-scene.tar.xz.b64",**identity(encoded),"mode":384},"parts":parts,
 "retained_task_sources_and_outputs_preserved":True,"current_shared49":qualification_status,"python":pyrow,
 "physical_scene_continuity":"Not asserted. Current saved bytes and modes match the fixed original task corpus.",
 "actual_original_compiler_calls":2,"new_compiler_calls":0,"new_GCC_calls":0,"new_native_calls":0,"new_guest_calls":0,
 "tar_readback_all_members_bytes_and_modes_equal":True,"archive_roundtrip_equal":True,"transport_parts_concatenate_exactly":True,
 "uncompressed_tar_materialized_on_disk":False}
manifest_raw=(json.dumps(manifest,indent=2,sort_keys=True)+"\n").encode();write(SEAL/"archive-manifest.json",manifest_raw)
seal_bytes=sum(p.stat().st_size for p in SEAL.rglob("*") if p.is_file())
physical=sum(row["bytes"] for raw,row in snapshot.values())+pyrow["bytes"]+seal_bytes
assert seal_bytes<64*1024*1024 and physical+len(tar_raw)+9995714+1024*1024<CAP
report={"schema":"heptakernel.reciprocal-retained-compile-seal-data-report.v1","status":"RETAINED_TASK_SEAL_PASS_SHARED49_CURRENT_CHECK_UNAVAILABLE",
 "archive_manifest":identity(manifest_raw),"original_files":48,"members":len(members),"seal_files_before_receipt":2+len(parts)+1,
 "physical_retained_task_seal_Python_before_receipt":physical,"logical_tar_bytes_conservatively_charged":len(tar_raw),
 "future_shared49_restoration_allowance_bytes":9995714,"receipt_reserve_bytes":1024*1024,
 "admitted_total":physical+len(tar_raw)+9995714+1024*1024,"maximum":CAP,"new_subject_calls":0,
 "current_shared49":qualification_status,"native_current_admission":"BLOCKED_PENDING_ACTUAL_SHARED49_RECOVERY_AND_PREFLIGHT"}
report_raw=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode();assert len(report_raw)<1024*1024
write(SEAL/"seal-report.json",report_raw)
seal_inventory=[]
for path in sorted(SEAL.rglob("*")):
 if path.is_file():
  raw,row=read(path);row["path"]=path.relative_to(SEAL).as_posix();seal_inventory.append(row)
print(json.dumps({"status":report["status"],"manifest":identity(manifest_raw),"report":identity(report_raw),"seal_root":str(SEAL),
 "original_files":48,"members":len(members),"seal_inventory":seal_inventory,"parts":parts,
 "physical_retained_bytes":physical+len(report_raw),"with_logical_tar":physical+len(report_raw)+len(tar_raw),
 "admitted_total":report["admitted_total"],"current_shared49":qualification_status,"new_subject_calls":0},sort_keys=True))
