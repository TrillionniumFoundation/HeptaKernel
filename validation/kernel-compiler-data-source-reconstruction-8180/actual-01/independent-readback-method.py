#!/usr/bin/env python3
"""Preserve and independently inspect one completed data-only source construction.

Never execute the constructor, its source inputs, generated HIA, any compiler
or any other saved method. Tar members are read in memory and never extracted.
"""
from pathlib import Path
import ast, base64, gzip, hashlib, io, json, os, stat, tarfile
ORIGINAL=Path("/tmp/heptakernel-8180-kernel-compile-01")
CODE=Path("/tmp/heptakernel-8180-compiler-reconstruction-k-01/reconstruct_ready_kernel_compiler_source.py")
ROOT=Path("/tmp/heptakernel-8180-source-reconstruction-publication-k-01")
PREFIX="validation/kernel-compiler-data-source-reconstruction-8180/actual-01"
OUT=ROOT/"publication"/PREFIX
EXPECTED_CODE={"bytes":101773,"sha256":"96c3087b268294594f6ae40bde72505a4b1856a6fd022ae3bd1bcd160cfba509","git_blob":"70c242a3717113191683225dfacf1974a4370a13"}
SOURCE_SHA="42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715"
DERIVED_SHA="b6dff397065cd77b8bcf7c517e4a10355ccc4fa63931cca1c4d13b8bbcb5201f"
OLD_HEADER=b"hia-asm.v1 hepta.hia.program.v8 selfhost\n"
NEW_HEADER=b"hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec\n"
def identity(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def read(p,limit=16<<20):
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd)
  assert stat.S_ISREG(a.st_mode) and a.st_size<=limit
  data=b""
  while len(data)<=a.st_size:
   b=os.read(fd,min(65536,a.st_size+1-len(data)))
   if not b:break
   data+=b
  z=os.fstat(fd)
  assert len(data)==a.st_size
  assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns)
  return data,stat.S_IMODE(a.st_mode)
 finally:os.close(fd)
def pairs(xs):
 d={}
 for k,v in xs:
  assert k not in d
  d[k]=v
 return d
def decode(b):
 return json.loads(b,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError(x)))
def save(name,b):
 p=OUT/name;p.parent.mkdir(parents=True,exist_ok=True)
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(b)
 assert read(p)[0]==b
 return identity(b)
def wire(o):return (json.dumps(o,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode()
expected_names={"candidate.hepta","construction-document.json","kernel-authoring-numeric.txt","kernel-authoring-template.txt","kernel-compiler-link-input.hepta","source-construction-receipt.json"}
assert {p.name for p in (ORIGINAL/"source-construction-01").iterdir()}==expected_names
paths={**{"outputs/"+n:ORIGINAL/"source-construction-01"/n for n in sorted(expected_names)},
 "inputs/reconstruct_ready_kernel_compiler_source.py":CODE,
 "original/stdout.txt":ORIGINAL/"source-construction-01.stdout",
 "original/stderr.txt":ORIGINAL/"source-construction-01.stderr",
 "original/execution.json":ORIGINAL/"source-construction-original-execution.json"}
raw={};modes={}
for name,path in paths.items():raw[name],modes[name]=read(path)
assert identity(raw["inputs/reconstruct_ready_kernel_compiler_source.py"])==EXPECTED_CODE
receipt=decode(raw["outputs/source-construction-receipt.json"])
execution=decode(raw["original/execution.json"])
stdout=decode(raw["original/stdout.txt"])
assert raw["original/stderr.txt"]==b""
assert execution["schema"]=="heptakernel.new-data-constructor-original-execution.v1"
assert execution["attempts"]==1
assert execution["initial"]["chunk_id"]=="ff537d" and execution["initial"]["session_id"]==79320
assert execution["completion"]["chunk_id"]=="df849d" and execution["completion"]["exit_code"]==0
assert execution["completion"]["output"]==""
assert execution["preflight"]["source"]==EXPECTED_CODE and execution["preflight"]["output_fresh"] is True
assert execution["argv"][1:4]==["-I","-S","-B"] and execution["argv"][4]==str(CODE)
assert execution["argv"][-2:]==["--output",str(ORIGINAL/"source-construction-01")]
assert len(execution["argv"])==9 and execution["argv"][5]=="--inputs"
input_root=Path(execution["argv"][6])
assert str(input_root)=="/workspace/scratch/8180d1087e74/source-review-02/ready-claim-old-compiler-custody-k-01/publication/validation/x86-ready-claim-kernel-compiler-custody-8180/inputs/hepta"
source_tree=ast.parse(raw["inputs/reconstruct_ready_kernel_compiler_source.py"].decode())
pin_nodes=[n.value for n in source_tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="PINNED_FILES"]
assert len(pin_nodes)==1
pins=ast.literal_eval(pin_nodes[0])
assert len(pins)==22
input_rows=[]
for path,expected in pins.items():
 b,mode=read(input_root/path)
 assert identity(b)==expected
 input_rows.append({"path":path,**expected})
assert receipt["inputs"]==input_rows
assert sum(r["bytes"] for r in input_rows)==receipt["input_bytes"]==377776
assert receipt["constructor_source"]==EXPECTED_CODE
assert receipt["status"]=="EXACT_HISTORICAL_SOURCE_RECONSTRUCTED_NEW_HEADER_DERIVED"
assert receipt["data_constructor_runs"]==1
assert receipt["requires_successful_process_exit"] is True
assert receipt["requires_complete_stderr_and_terminal_custody"] is True
assert receipt["failure_marker"]=="construction-failure.json"
for k in ("original_archive_recovered","original_compiler_image_recovered","new_compiler_build_observed","whole_ready_claim_compilation_observed","construction_document_is_verified_program"):
 assert receipt[k] is False
for name,expected in receipt["outputs"].items():
 assert name in expected_names-{"source-construction-receipt.json"}
 assert identity(raw["outputs/"+name])==expected
assert set(receipt["outputs"])==expected_names-{"source-construction-receipt.json"}
candidate=raw["outputs/candidate.hepta"];derived=raw["outputs/kernel-compiler-link-input.hepta"]
assert candidate.startswith(OLD_HEADER) and derived.startswith(NEW_HEADER)
assert len(candidate)==570742 and len(derived)==570753
assert hashlib.sha256(candidate).hexdigest()==SOURCE_SHA
assert hashlib.sha256(derived).hexdigest()==DERIVED_SHA
assert candidate[len(OLD_HEADER):]==derived[len(NEW_HEADER):]
assert receipt["body_identity"]==identity(candidate[len(OLD_HEADER):])
assert receipt["first_line_only_change"] is True
assert receipt["original_header"]==OLD_HEADER.decode() and receipt["derived_header"]==NEW_HEADER.decode()
doc=decode(raw["outputs/construction-document.json"])
assert doc["schema"]=="hepta.hia.program.v8" and doc["module"]=="selfhost" and "exports" not in doc
shape={"functions":len(doc["functions"]),"blocks":sum(len(f["blocks"]) for f in doc["functions"]),"ops":sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"])}
assert shape==receipt["shape"]=={"functions":133,"blocks":1847,"ops":9560}
assert all(f["effects"]==["read","write","trap"] for f in doc["functions"])
assert stdout=={"status":receipt["status"],"receipt":identity(raw["outputs/source-construction-receipt.json"]),"historical_source":identity(candidate),"new_compiler_input":identity(derived)}
assert raw["original/stdout.txt"]==(json.dumps(stdout,sort_keys=True)+"\n").encode()
interpreter=execution["preflight"]["interpreter"]
binary,_=read(Path(interpreter["resolved"]),16<<20)
assert len(binary)==interpreter["bytes"] and hashlib.sha256(binary).hexdigest()==interpreter["sha256"]
OUT.mkdir(mode=0o700,parents=True,exist_ok=False)
inventory=[]
for name,b in raw.items():
 save(name,b)
 inventory.append({"member":name,"original_path":str(paths[name]),"original_mode":modes[name],"retained_mode":384,**identity(b)})
manifest={"schema":"heptakernel.source-construction-original-file-inventory.v1","files":inventory,"file_count":len(inventory),"total_bytes":sum(x["bytes"] for x in inventory),"archive_member_mode":384,"archive_metadata":"canonical mtime0/uid0/gid0; complete member payloads unchanged"}
manifest_id=save("original-file-inventory.json",wire(manifest))
assert len(inventory)==10 and manifest["total_bytes"]==6235143
tar_buffer=io.BytesIO()
with tarfile.open(fileobj=tar_buffer,mode="w",format=tarfile.USTAR_FORMAT) as archive:
 for name in sorted(raw):
  info=tarfile.TarInfo(name)
  info.size=len(raw[name]);info.mode=0o600;info.uid=info.gid=0;info.mtime=0
  info.uname=info.gname=""
  archive.addfile(info,io.BytesIO(raw[name]))
tar_bytes=tar_buffer.getvalue()
gzip_buffer=io.BytesIO()
with gzip.GzipFile(fileobj=gzip_buffer,mode="wb",filename="",mtime=0,compresslevel=9) as f:f.write(tar_bytes)
gzip_bytes=gzip_buffer.getvalue()
b64=base64.b64encode(gzip_bytes)
encoded=b"\n".join(b64[i:i+76] for i in range(0,len(b64),76))+b"\n"
archive_id=save("originals.tar.gz.base64",encoded)
retained,_=read(OUT/"originals.tar.gz.base64")
assert retained==encoded and base64.b64decode(b"".join(retained.splitlines()),validate=True)==gzip_bytes
assert gzip.decompress(gzip_bytes)==tar_bytes
checked=[]
with tarfile.open(fileobj=io.BytesIO(tar_bytes),mode="r:") as archive:
 for member in archive:
  assert member.name in raw and member.name not in checked
  assert member.isfile() and member.mode==0o600 and member.uid==member.gid==member.mtime==0
  assert not member.pax_headers and not member.linkname
  assert member.size==len(raw[member.name])
  f=archive.extractfile(member)
  assert f is not None and f.read(member.size+1)==raw[member.name]
  checked.append(member.name)
assert checked==sorted(raw)
for name,path in paths.items():
 after,mode=read(path)
 assert after==raw[name] and mode==modes[name]
for path,expected in pins.items():assert identity(read(input_root/path)[0])==expected
assert {p.name for p in (ORIGINAL/"source-construction-01").iterdir()}==expected_names
assert not (ORIGINAL/"source-construction-01"/"construction-failure.json").exists()
for k in ("old_project_module_imports","old_Code_instantiations","old_verifier_or_public_renderer_calls","old_bootstrap_or_test_invocations","compiler_executable_invocations","native_subject_calls","guest_boots"):
 assert receipt[k]==0
report={
 "schema":"heptakernel.kernel-compiler-source-construction-readonly-peer.v1",
 "status":"ORIGINAL_DATA_CONSTRUCTION_OUTPUTS_AND_TERMINAL_VERIFIED",
 "qualification":"One completed data-only reconstruction; no compiler or generated-code execution by this reader.",
 "original_execution":identity(raw["original/execution.json"]),
 "original_receipt":identity(raw["outputs/source-construction-receipt.json"]),
 "original_stdout":identity(raw["original/stdout.txt"]),
 "original_stderr":identity(raw["original/stderr.txt"]),
 "source":EXPECTED_CODE,
 "original_attempts":1,
 "original_terminal":{"initial_chunk":"ff537d","session_id":79320,"completion_chunk":"df849d","exit_code":0},
 "stdout_matches_receipt_and_both_output_identities":True,
 "complete_stderr_empty":True,
 "fresh_original_output_and_failure_marker_absence_checked":True,
 "pinned_inputs":{"files":len(input_rows),"bytes":sum(r["bytes"] for r in input_rows),"whole_originals_and_after_read_identical":True},
 "original_interpreter_rechecked_as_data":{"resolved":interpreter["resolved"],**identity(binary)},
 "original_historical_source":identity(candidate),
 "new_first_line_derived_source":identity(derived),
 "first_line_only":{"old":OLD_HEADER.decode(),"new":NEW_HEADER.decode(),"body":identity(candidate[len(OLD_HEADER):]),"complete_body_equal":True},
 "construction_document":{"identity":identity(raw["outputs/construction-document.json"]),"schema":doc["schema"],"module":doc["module"],"shape":shape,"exports_absent":True,"all_declared_effects_exact_read_write_trap":True,"verified_program_qualification":False},
 "retained_originals":{"inventory":manifest_id,"files":len(inventory),"bytes":manifest["total_bytes"],"complete_original_bytes":True,"stored_mode":384},
 "archive":{"base64":archive_id,"gzip":identity(gzip_bytes),"tar":identity(tar_bytes),"members":len(checked),"member_bytes":manifest["total_bytes"],"all_member_whole_identities_checked":True,"full_archive_readback":True,"member_metadata_canonicalized":True,"extraction_performed":False},
 "original_input_and_output_postreads_unchanged":True,
 "this_reader_executed_saved_constructor":False,
 "this_reader_executed_saved_methods_or_compilers_or_generated_code":False,
 "historical_original_archive_custody_recovered":False,
 "historical_original_binary_custody_recovered":False,
 "compiler_or_complete_ready_claim_build_covered_by_this_dataset":False,
 "limits":"The preserved ROOT terminal record establishes this one invocation. No later compiler build is inferred from source reconstruction. Historical byte equality is distinct from recovery of an old binary or original archive."
}
report_id=save("independent-readonly-review.json",wire(report))
print(json.dumps({"status":report["status"],"files":len(inventory),"original_bytes":manifest["total_bytes"],"review":report_id,"inventory":manifest_id,"archive":archive_id,"gzip":identity(gzip_bytes),"tar":identity(tar_bytes),"constructor_runs_by_this_reader":0},sort_keys=True))
