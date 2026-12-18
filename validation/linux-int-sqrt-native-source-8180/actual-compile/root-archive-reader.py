from pathlib import Path
import hashlib, io, json, lzma, stat, struct, tarfile
ROOT=Path(__file__).resolve().parent
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()}
def read(p,limit=8*1024**2):
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_size<=limit
 b=p.read_bytes();a=p.lstat();assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)
 return b,stat.S_IMODE(a.st_mode)
def same(a,b):
 return all(a[k]==b[k] for k in ("bytes","sha256","git_blob"))
manifest_bytes,_=read(ROOT/"expected-custody.json")
assert identity(manifest_bytes)["git_blob"]=="ba9c2a0b3eb71474c226dcbc63ebd00a7c9b6f63"
m=json.loads(manifest_bytes)
archive_bytes,archive_mode=read(Path(m["archive"]["path"]))
assert same(identity(archive_bytes),m["archive"]) and archive_mode==m["archive"]["mode"]
dec=lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=64*1024**2)
tar_bytes=dec.decompress(archive_bytes,max_length=8*1024**2)
assert dec.eof and not dec.unused_data and len(tar_bytes)%512==0
expected={x["name"]:x for x in m["whole_task_members"]}
assert len(expected)==53
actual={}; payload=0; dirs=0; last=0; files={}
with tarfile.open(fileobj=io.BytesIO(tar_bytes),mode="r:") as tf:
 for info in tf:
  assert info.name in expected and info.name not in actual and not info.name.startswith("/")
  assert ".." not in Path(info.name).parts and info.mode==expected[info.name]["mode"]
  assert info.uid==info.gid==info.mtime==0 and not info.uname and not info.gname
  last=max(last,info.offset_data+((info.size+511)//512)*512)
  e=expected[info.name]
  if info.isdir():
   assert e["type"]=="directory" and info.size==0
   dirs+=1; actual[info.name]={"type":"directory","mode":info.mode}
  else:
   assert info.isfile() and e["type"]=="file" and info.size==e["bytes"]
   raw=tf.extractfile(info).read()
   assert same(identity(raw),e)
   live,mode=read(Path(e["source_path"]));assert mode==e["mode"] and live==raw
   payload+=len(raw);files[info.name]=raw
   actual[info.name]={"type":"file","mode":info.mode,**identity(raw)}
assert len(actual)==53 and len(files)==40 and dirs==13
assert len(tar_bytes)-last>=1024 and not any(tar_bytes[last:])
obj=files["task/compile-01/int_sqrt.o"]
for n in (1,2):
 assert files["task/compile-01/compile-"+str(n)+".stdout"]==obj
 assert files["task/compile-01/compile-"+str(n)+".stderr"]==b""
assert same(identity(obj),m["original_object"])
assert identity(files["task/compile-01/compiler"])["git_blob"]=="56a78bd57f33313b8ecbec3a87cf10794940956f"
header=struct.unpack_from("<16sHHIQQQIHHHHHH",obj)
assert header[6]+header[12]*64==len(obj) and header[12]==8
sections=[struct.unpack_from("<IIQQQQIIQQ",obj,header[6]+i*64) for i in range(8)]
names=sections[header[13]]; st=obj[names[4]:names[4]+names[5]]; byname={}
for s in sections:
 end=st.index(0,s[0]);name=st[s[0]:end].decode("ascii");assert name not in byname
 byname[name]=obj[s[4]:s[4]+s[5]]
assert same(identity(byname[".text"]),m["whole_text"])
assert same(identity(byname[".hia.abi"]),m["complete_metadata"])
assert len(byname[".rela.text"])==0
assert byname[".hia.abi"]==bytes.fromhex(files["task/source/validation/linux-int-sqrt-source-8180/expected-metadata.hex"].decode())
result={"schema":"heptakernel.sqrt-recovered-compile-root-archive-review.v1",
 "status":"COMPLETE_XZ_AND_ALL_ORIGINAL_MEMBER_BYTES_AND_MODES_PASS",
 "archive":identity(archive_bytes),"tar":identity(tar_bytes),"members":53,"files":40,"directories":13,"payload_bytes":payload,
 "all_archived_members_equal_expected_names_content_and_modes":True,
 "all40_archived_files_equal_current_original_source_files":True,
 "all_two_complete_stdout_equal_original_object":True,"all_stderr_empty":True,
 "original_compiler_copy":identity(files["task/compile-01/compiler"]),
 "object":identity(obj),"text":identity(byname[".text"]),"metadata":identity(byname[".hia.abi"]),
 "no_external_relocations":True,"complete_predicted_metadata_equal":True,
 "archive_trailer_zero":True,"old_unknown_record_preserved":True,
 "new_HIA_calls":0,"new_GCC_calls":0,"new_native_calls":0,"new_guest_calls":0,
 "scope":"Bounded XZ/TAR data reads without extracting files or executing archived code. This archive is the new recovered task, not the missing old directory."}
out=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()
with (ROOT/"review.json").open("xb") as f:assert f.write(out)==len(out)
print(out.decode(),end="")
